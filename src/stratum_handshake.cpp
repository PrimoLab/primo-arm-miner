/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
#include <stdbool.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <jansson.h>

#include "dev_fee.h"
#include "miner.h"
#include "stratum_internal.h"

enum stratum_wait_status {
    STRATUM_WAIT_OK = 0,
    STRATUM_WAIT_TIMEOUT,
    STRATUM_WAIT_RECV_ERROR,
    STRATUM_WAIT_JSON_ERROR,
    STRATUM_WAIT_SEND_ERROR,
    STRATUM_WAIT_PROTOCOL_ERROR,  /* an interleaved message failed fatally */
    STRATUM_WAIT_RECONNECT,       /* an interleaved client.reconnect ended the session */
};

enum stratum_request_id {
    STRATUM_REQUEST_SUBSCRIBE = 1,
    STRATUM_REQUEST_AUTHORIZE = 2,
    STRATUM_REQUEST_EXTRANONCE_SUBSCRIBE = 3,
    STRATUM_REQUEST_LOGIN = 4,  /* Monero dialect single-call handshake */
    /* id 5 = Monero "keepalived" (sent from stratum_xmr.cpp). Keep every
     * fire-and-forget request id below 10: the response dispatch ignores
     * ids < 10, submit ids start at 10. */
};

static bool stratum_reply_matches_id(json_t *reply, uint32_t expected_id)
{
    uint32_t reply_id = 0;
    json_t *method = json_object_get(reply, "method");

    /* A message with a method is a request or notification from the pool,
     * whatever its id: a server request reusing id 1-4 is not our reply. */
    if (method && !json_is_null(method))
        return false;
    return stratum_parse_rpc_id(json_object_get(reply, "id"), &reply_id) &&
           reply_id == expected_id;
}

/* Messages the pool interleaves before the awaited reply are handled as in
 * the session loop, and a FATAL one ends the wait the way it ends the loop
 * (the caller fails the handshake, the service thread reconnects) — except
 * while waiting for the subscribe reply: nothing is negotiated yet, so a
 * message that early can fail validation without anything being wrong with
 * the session (a job is deferred until the reply, see deferred_notify). */
/* deferred (subscribe only, else NULL): the MINING-STATE messages that arrive
 * before the awaited reply (a job, a difficulty or target, an extranonce) are
 * appended there, in order, instead of being handled -- a job built now would
 * use the previous session's extranonce, and a difficulty applied now would
 * reach a job sent before it; the caller handles them, in order, once the
 * reply has been applied. Control messages (client.reconnect, get_version,
 * ping, show_message) are handled at once, as before: a pool may wait for
 * their answer. More than STRATUM_DEFERRED_MAX of them fails the wait. */
#define STRATUM_DEFERRED_MAX 64

static bool stratum_message_is_mining_state(json_t *val)
{
    const char *method = json_string_value(json_object_get(val, "method"));
    return method && (!strcmp(method, "mining.notify") || !strcmp(method, "mining.set_difficulty") ||
                      !strcmp(method, "mining.set_target") || !strcmp(method, "mining.set_extranonce"));
}

static enum stratum_wait_status stratum_wait_for_response(struct stratum_ctx *sctx, int expected_id,
    json_t **reply_out, int timeout, bool log_timeout, json_t *deferred)
{
    bool fatal_ends_wait = expected_id != STRATUM_REQUEST_SUBSCRIBE;
    json_error_t err;
    time_t deadline = 0;

    *reply_out = NULL;
    /* Dev slot: the slice end is a hard deadline for every handshake wait,
     * including a "no deadline" one (timeout 0). */
    timeout = devfee_clamp_setup_timeout(sctx->pooln, timeout);
    if (timeout > 0)
        deadline = stratum_monotonic_seconds() + timeout;

    while (1) {
        char *line;
        json_t *val;
        bool timed_out = false;
        int receive_timeout = miner_get_pool_timeout(sctx->pooln);

        if (deadline > 0) {
            time_t now = stratum_monotonic_seconds();
            if (now >= deadline)
                return STRATUM_WAIT_TIMEOUT;
            receive_timeout = (int)(deadline - now);
            if (receive_timeout < 1)
                receive_timeout = 1;
        }

        line = stratum_recv_line_timeout(sctx, receive_timeout, &timed_out, log_timeout);
        if (!line)
            return timed_out ? STRATUM_WAIT_TIMEOUT : STRATUM_WAIT_RECV_ERROR;

        val = JSON_LOADS(line, &err);
        if (!val) {
            applog(LOG_ERR, "Handshake reply is not valid JSON at line %d %s", err.line, err.text);
            free(line);
            return STRATUM_WAIT_JSON_ERROR;
        }

        if (stratum_reply_matches_id(val, (uint32_t)expected_id)) {
            free(line);
            *reply_out = val;
            return STRATUM_WAIT_OK;
        }

        if (deferred && stratum_message_is_mining_state(val)) {
            /* json_array_append_new takes the reference, also on failure */
            if (json_array_size(deferred) >= STRATUM_DEFERRED_MAX ||
                json_array_append_new(deferred, val) != 0) {
                if (json_array_size(deferred) >= STRATUM_DEFERRED_MAX)
                    json_decref(val);
                applog(LOG_ERR, "Too many pool messages before the subscribe reply");
                free(line);
                return STRATUM_WAIT_PROTOCOL_ERROR;
            }
            free(line);
            continue;
        }

        if (!stratum_handle_json_message(sctx, val) && fatal_ends_wait) {
            applog(LOG_ERR, "Fatal stratum protocol error during the handshake");
            json_decref(val);
            free(line);
            return STRATUM_WAIT_PROTOCOL_ERROR;
        }
        json_decref(val);
        free(line);
        /* A client.reconnect handled just now closed this session: the reply
         * will not come. Say so, instead of reading the closed socket and
         * reporting a timeout the pool never caused. */
        if (__atomic_load_n(&sctx->reconnect_requested, __ATOMIC_ACQUIRE))
            return STRATUM_WAIT_RECONNECT;
    }
}

static enum stratum_wait_status stratum_send_request_and_wait(struct stratum_ctx *sctx, char *request,
    int expected_id, int timeout, useconds_t post_send_delay_us, json_t **reply_out, bool log_timeout,
    json_t *deferred = NULL)
{
    *reply_out = NULL;

    /* Dev slot past its slice end: no further handshake step (each one
     * would get the clamp's 1 s floor and the setup would overrun). */
    if (devfee_setup_expired(sctx->pooln))
        return STRATUM_WAIT_TIMEOUT;
    if (!stratum_send_line(sctx, request))
        return STRATUM_WAIT_SEND_ERROR;
    if (post_send_delay_us > 0)
        usleep(post_send_delay_us);

    return stratum_wait_for_response(sctx, expected_id, reply_out, timeout, log_timeout, deferred);
}

static char *stratum_build_subscribe_request(const struct stratum_ctx *sctx, bool retry)
{
    json_t *params = json_array();

    if (!params)
        return NULL;

    if (!retry) {
        if (!stratum_json_array_append_string(params, USER_AGENT))
            goto out;
        if (sctx->session_id &&
            !stratum_json_array_append_string(params, sctx->session_id)) {
            goto out;
        }
    }

    return stratum_build_request_line("mining.subscribe", STRATUM_REQUEST_SUBSCRIBE, params);

out:
    json_decref(params);
    return NULL;
}

static char *stratum_build_authorize_request(const char *user, const char *pass)
{
    json_t *params = json_array();

    if (!params)
        return NULL;
    if (!stratum_json_array_append_string(params, user) ||
        !stratum_json_array_append_string(params, pass)) {
        json_decref(params);
        return NULL;
    }

    return stratum_build_request_line("mining.authorize", STRATUM_REQUEST_AUTHORIZE, params);
}

static char *stratum_build_extranonce_subscribe_request(void)
{
    json_t *params = json_array();

    if (!params)
        return NULL;

    return stratum_build_request_line("mining.extranonce.subscribe",
                                      STRATUM_REQUEST_EXTRANONCE_SUBSCRIBE, params);
}

static bool stratum_reply_has_rpc_error(json_t *reply, bool allow_false_result, json_t **result_out,
    json_t **error_out)
{
    json_t *result = json_object_get(reply, "result");
    json_t *error = json_object_get(reply, "error");
    bool result_failed = !result || json_is_null(result) ||
        (!allow_false_result && json_is_false(result));

    if (result_out)
        *result_out = result;
    if (error_out)
        *error_out = error;

    return result_failed || (error && !json_is_null(error));
}

static void stratum_log_rpc_error(json_t *err_val)
{
    char *dump = NULL;

    if (err_val)
        dump = json_dumps(err_val, JSON_INDENT(3));
    if (!dump)
        dump = strdup("RPC error detail was not provided");

    applog(LOG_ERR, "Pool RPC call failed: %s", dump ? dump : "(oom)");
    free(dump);
}

static const char *get_stratum_session_id(json_t *val)
{
    json_t *entries = json_array_get(val, 0);
    if (!json_is_array(entries))
        return NULL;
    for (size_t i = 0; i < json_array_size(entries); ++i) {
        json_t *entry = json_array_get(entries, i);
        if (!json_is_array(entry))
            break;
        const char *method = json_string_value(json_array_get(entry, 0));
        if (method && strcasecmp(method, "mining.notify") == 0)
            return json_string_value(json_array_get(entry, 1));
    }
    return NULL;
}

bool stratum_parse_extranonce(struct stratum_ctx *sctx, json_t *params, int pndx)
{
    const char *xnonce1 = json_string_value(json_array_get(params, pndx));
    json_t *xn2_val = json_array_get(params, pndx + 1);
    size_t xnonce1_hex_len = xnonce1 ? strlen(xnonce1) : 0;
    int xn1_size = (int)(xnonce1_hex_len / 2);
    int xn2_size = 0;
    bool is_verus = (opt_algo == ALGO_VERUS || stratum_is_verus_protocol_load(sctx));
    bool xn2_present = xn2_val && !json_is_null(xn2_val);
    bool xn2_valid = false;

    if (!xnonce1) {
        applog(LOG_ERR, "Subscription does not provide extranonce1");
        goto out;
    }
    if ((xnonce1_hex_len & 1u) != 0) {
        applog(LOG_ERR, "Invalid extranonce1 hex length");
        goto out;
    }
    /* Size 0 is legal: Braiins Pool subscribes with extranonce1 = "" (the
     * coinbase simply carries no pool-assigned prefix; extranonce2 is the
     * only per-connection nonce material). */
    if (xn1_size > 32) {
        applog(LOG_ERR, "Unsupported extranonce1 size of %d", xn1_size);
        goto out;
    }

    if (json_is_integer(xn2_val)) {
        json_int_t parsed = json_integer_value(xn2_val);
        if (parsed >= 0 && parsed <= 32) {
            xn2_size = (int)parsed;
            xn2_valid = true;
        }
    } else if (json_is_string(xn2_val)) {
        const char *xn2_str = json_string_value(xn2_val);
        char *end = NULL;
        long parsed = 0;

        if (xn2_str && xn2_str[0]) {
            errno = 0;
            parsed = strtol(xn2_str, &end, 10);
            if (errno == 0 && end && *end == '\0' && parsed >= 0 && parsed <= 32) {
                xn2_size = (int)parsed;
                xn2_valid = true;
            }
        }
    }

    if (xn2_present && !xn2_valid) {
        applog(LOG_ERR, "Failed to get valid extranonce2_size");
        goto out;
    }

    if (xn2_size == 0) {
        if (!is_verus) {
            applog(LOG_ERR, "Standard subscription requires a nonzero extranonce2 size");
            goto out;
        }

        xn2_size = 32 - xn1_size;
        if (xn2_size < 1) {
            applog(LOG_ERR, "Failed to derive a valid Verus extranonce2 size");
            goto out;
        }
    }

    if (is_verus) {
        if (xn2_size < 1 || xn1_size + xn2_size != 32) {
            applog(LOG_ERR, "Invalid Verus nonce layout (xnonce1=%d, xnonce2=%d)",
                   xn1_size, xn2_size);
            goto out;
        }
    } else if (xn2_size < 2 || xn2_size > 16) {
        applog(LOG_ERR, "Unsupported standard extranonce2 byte count: %d", xn2_size);
        goto out;
    } else if (xn1_size > 12) {
        /* Lower bound removed: empty extranonce1 is valid (Braiins). */
        applog(LOG_ERR, "Standard extranonce1 exceeds the 12-byte limit; received %d", xn1_size);
        goto out;
    }

    if (!stratum_set_extranonce(sctx, xnonce1, xn2_size))
        goto out;

    if (opt_debug) {
        applog(LOG_DEBUG, "Stratum extranonce1: %s (size=%zu), extranonce2_size=%d",
               xnonce1, sctx->xnonce1_size, xn2_size);
    }

    return true;

out:
    return false;
}

static bool stratum_apply_subscribe_reply(struct stratum_ctx *sctx, json_t *reply)
{
    json_t *res_val = json_object_get(reply, "result");
    const char *sid;

    if (!stratum_parse_extranonce(sctx, res_val, 1))
        return false;

    sid = get_stratum_session_id(res_val);
    if (opt_debug && sid)
        applog(LOG_DEBUG, "Selected subscription session: %s", sid);
    stratum_store_session_id(sctx, sid);

    return true;
}

bool stratum_subscribe(struct stratum_ctx *sctx)
{
    json_t *val = NULL;
    json_t *early = json_array();   /* mining-state messages sent before the reply */
    bool ret = false;

    if (!early) {
        applog(LOG_ERR, "Cannot allocate the subscribe message queue");
        return false;
    }
    int attempt;

    for (attempt = 0; attempt < 2 && !ret; attempt++) {
        char *request = stratum_build_subscribe_request(sctx, attempt > 0);
        enum stratum_wait_status wait_status;
        json_t *err_val = NULL;

        if (!request)
            goto out;

        wait_status = stratum_send_request_and_wait(sctx, request, STRATUM_REQUEST_SUBSCRIBE, 30,
                                                    50000, &val, true, early);
        free(request);
        if (wait_status == STRATUM_WAIT_SEND_ERROR)
            goto out;

        if (wait_status == STRATUM_WAIT_TIMEOUT) {
            applog(LOG_ERR, "Pool subscription reply did not arrive before its deadline");
            goto out;
        }
        if (wait_status != STRATUM_WAIT_OK)
            goto out;

        if (stratum_reply_has_rpc_error(val, true, NULL, &err_val)) {
            if (opt_debug || attempt > 0)
                stratum_log_rpc_error(err_val);
            json_decref(val);
            val = NULL;
            continue;
        }
        if (!stratum_apply_subscribe_reply(sctx, val))
            goto out;

        ret = true;
    }

out:
    if (val)
        json_decref(val);
    /* Messages pushed before the subscribe reply, in their order, now that
     * this session's extranonce is known (handled as in the session loop: a
     * fatal one fails the setup). */
    if (early) {
        for (size_t i = 0; ret && i < json_array_size(early); i++) {
            if (!stratum_handle_json_message(sctx, json_array_get(early, i))) {
                applog(LOG_ERR, "Fatal stratum protocol error during the handshake");
                ret = false;
            }
        }
        json_decref(early);
    }

    return ret;
}

static bool stratum_apply_authorize_reply(struct stratum_ctx *sctx, json_t *reply, const char *user)
{
    json_t *err_val;
    json_t *result = NULL;

    /* Only a JSON true authorizes: 0, "", [] and {} used to count. */
    if (stratum_reply_has_rpc_error(reply, false, &result, &err_val) || !json_is_true(result)) {
        if (err_val && json_is_array(err_val)) {
            /* Pool text on ONE log line, control bytes replaced: a newline
             * in it could otherwise forge a status line (the APK reads them). */
            const char *reason = json_string_value(json_array_get(err_val, 1));
            char shown[256];
            applog(LOG_ERR, "Pool denied authentication with reason: %s",
                   reason ? stratum_printable(reason, shown, sizeof(shown)) : "(none)");
        } else {
            applog(LOG_ERR, "Pool denied authentication without an error array");
        }
        stratum_set_authenticated(sctx, false);
        return false;
    }

    applog(LOG_INFO, "Stratum authorization succeeded for %s", user);
    stratum_set_authenticated(sctx, true);
    return true;
}

/* Best effort: only a fatal interleaved message (false) fails the caller. */
static bool stratum_try_extranonce_subscribe(struct stratum_ctx *sctx)
{
    json_t *extra = NULL;
    json_t *res_val;
    char *request = stratum_build_extranonce_subscribe_request();
    enum stratum_wait_status wait_status;

    if (!request)
        return true;

    wait_status = stratum_send_request_and_wait(sctx, request, STRATUM_REQUEST_EXTRANONCE_SUBSCRIBE, 2,
                                                0, &extra, false);
    free(request);

    if (wait_status == STRATUM_WAIT_SEND_ERROR) {
        if (opt_debug)
            applog(LOG_DEBUG, "Failed to send extranonce subscribe, continuing...");
        return true;
    }
    if (wait_status == STRATUM_WAIT_TIMEOUT) {
        if (opt_debug)
            applog(LOG_DEBUG, "stratum extranonce subscribe timed out, continuing...");
        return true;
    }
    if (wait_status == STRATUM_WAIT_PROTOCOL_ERROR)
        return false;
    if (wait_status != STRATUM_WAIT_OK)
        return true;

    res_val = json_object_get(extra, "result");
    if (opt_debug && (!res_val || json_is_false(res_val)))
        applog(LOG_DEBUG, "Pool did not accept optional extranonce subscription");
    json_decref(extra);
    return true;
}

bool stratum_authorize(struct stratum_ctx *sctx, const char *user, const char *pass)
{
    json_t *val = NULL;
    char *request;
    bool ret = false;
    enum stratum_wait_status wait_status;

    /* --help documents "x" as the default password, and the Monero login
     * and the dev fee already send it; an unset one went out empty. */
    request = stratum_build_authorize_request(user, pass && pass[0] ? pass : "x");
    if (!request)
        goto out;

    /* 30 s, like the subscribe and login replies. It was 0 ("no deadline",
     * from ccminer), leaving only each read's network timeout (300 s by
     * default): a pool that took the connection and the subscribe but never
     * answered authorize held the session for 5 minutes before failover. */
    wait_status = stratum_send_request_and_wait(sctx, request, STRATUM_REQUEST_AUTHORIZE, 30, 0, &val,
                                                true);
    free(request);

    if (wait_status == STRATUM_WAIT_SEND_ERROR)
        goto out;
    if (wait_status == STRATUM_WAIT_TIMEOUT)
        applog(LOG_ERR, "stratum_authorize timed out");
    if (wait_status != STRATUM_WAIT_OK)
        goto out;

    if (!stratum_apply_authorize_reply(sctx, val, user))
        goto out;

    ret = stratum_try_extranonce_subscribe(sctx);

out:
    if (val)
        json_decref(val);

    return ret;
}

#ifdef PRIMO_RANDOMX
/*
 * Monero dialect handshake: ONE "login" call replaces subscribe+authorize.
 * The reply's result carries the pool-assigned session id (echoed on every
 * submit) and the first job, which is applied through the same path as
 * later "job" notifications (xmr_stratum_handle_job).
 */
bool xmr_stratum_login(struct stratum_ctx *sctx, const char *user, const char *pass)
{
    json_t *val = NULL;
    json_t *params;
    json_t *algo_arr;
    json_t *result = NULL;
    json_t *error = NULL;
    char *request;
    bool ret = false;
    enum stratum_wait_status wait_status;

    params = json_object();
    algo_arr = json_array();
    if (!params || !algo_arr) {
        if (params)
            json_decref(params);
        if (algo_arr)
            json_decref(algo_arr);
        return false;
    }
    json_object_set_new(params, "login", json_string(user ? user : ""));
    json_object_set_new(params, "pass", json_string(pass && pass[0] ? pass : "x"));
    json_object_set_new(params, "agent", json_string(USER_AGENT));
    json_array_append_new(algo_arr, json_string("rx/0"));
    json_object_set_new(params, "algo", algo_arr);

    request = xmr_build_request_line("login", STRATUM_REQUEST_LOGIN, params);
    if (!request)
        return false;

    sctx->xmr_awaiting_login = 1;
    wait_status = stratum_send_request_and_wait(sctx, request, STRATUM_REQUEST_LOGIN, 30, 0,
                                                &val, true);
    free(request);

    if (wait_status == STRATUM_WAIT_TIMEOUT)
        applog(LOG_ERR, "RandomX login timed out");
    if (wait_status != STRATUM_WAIT_OK)
        goto out;

    if (stratum_reply_has_rpc_error(val, false, &result, &error)) {
        stratum_log_rpc_error(error);
        goto out;
    }

    {
        const char *rpc_session_id = json_string_value(json_object_get(result, "id"));
        json_t *job = json_object_get(result, "job");

        if (!rpc_session_id || !rpc_session_id[0]) {
            applog(LOG_ERR, "RandomX login: no session id in reply");
            goto out;
        }
        stratum_store_session_id(sctx, rpc_session_id);
        stratum_set_authenticated(sctx, true);
        applog(LOG_INFO, "RandomX login OK for %s", user ? user : "");

        /* Nonce ownership, decided BEFORE the first job is applied below —
         * build_xmr_work() reads this flag to mask the scan range. Always
         * recomputed from this reply so a reconnect (or a switch to a pool
         * that does not advertise the extension) cannot inherit the previous
         * pool's mode. xmrig's wire signal, same 24-bit mask. */
        {
            json_t *extensions = json_object_get(result, "extensions");
            size_t ext_index;
            json_t *ext_value;

            sctx->xmr_nicehash = opt_nicehash ? 1 : 0;
            if (json_is_array(extensions)) {
                json_array_foreach(extensions, ext_index, ext_value) {
                    const char *name = json_string_value(ext_value);
                    if (name && !strcasecmp(name, "nicehash")) {
                        sctx->xmr_nicehash = 1;
                        break;
                    }
                }
            }
            if (sctx->xmr_nicehash)
                applog(LOG_INFO, "RandomX: nicehash nonce mode%s — pool owns the nonce MSB, "
                                 "scanning the low 24 bits",
                       opt_nicehash ? " (forced by --nicehash)" : "");
        }

        /* First job rides on the login reply; failing that, apply one the
         * pool pushed before the reply (held by xmr_stratum_handle_job_notify
         * until now, when nonce ownership is known). The reply's job wins:
         * it is the newer of the two. NOTE: this triggers the initial
         * RandomX dataset build (~14 s on 8 cores) before work is published. */
        sctx->xmr_awaiting_login = 0;
        if (json_is_object(job)) {
            if (!xmr_stratum_handle_job(sctx, job)) {
                applog(LOG_ERR, "RandomX login: could not apply initial job");
                goto out;
            }
        } else if (sctx->xmr_prelogin_job) {
            /* Validated when it was held (xmr_stratum_handle_job_notify),
             * so this cannot fail on its content; not fatal either way. */
            if (!xmr_stratum_handle_job(sctx, sctx->xmr_prelogin_job))
                applog(LOG_WARNING, "RandomX login: could not apply the job sent before the login reply");
        }
    }
    ret = true;

out:
    sctx->xmr_awaiting_login = 0;
    if (sctx->xmr_prelogin_job) {
        json_decref(sctx->xmr_prelogin_job);
        sctx->xmr_prelogin_job = NULL;
    }
    if (val)
        json_decref(val);

    return ret;
}
#endif /* PRIMO_RANDOMX */
