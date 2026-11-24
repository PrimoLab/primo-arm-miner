/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <jansson.h>

#include "dev_fee.h"
#include "miner.h"
#include "stratum_internal.h"

enum stratum_message_status {
    STRATUM_MESSAGE_OK = 0,
    STRATUM_MESSAGE_IGNORED,
    STRATUM_MESSAGE_FATAL,
};

struct stratum_method_ctx {
    struct stratum_ctx *sctx;
    json_t *id;
    json_t *params;
    const struct stratum_protocol_ops *ops;
};

typedef enum stratum_message_status (*stratum_method_handler_fn)(const struct stratum_method_ctx *ctx);

struct stratum_method_handler {
    const char *name;
    stratum_method_handler_fn handle;
};

struct stratum_response_view {
    uint32_t id;
    json_t *result;
    json_t *error;
};

static enum stratum_message_status stratum_status_from_bool(bool ok)
{
    return ok ? STRATUM_MESSAGE_OK : STRATUM_MESSAGE_FATAL;
}

bool stratum_parse_rpc_id(json_t *id_val, uint32_t *id_out)
{
    const char *id_str;
    char *endptr;
    unsigned long parsed;
    json_int_t id;

    if (!id_val || json_is_null(id_val))
        return false;

    if (json_is_integer(id_val)) {
        id = json_integer_value(id_val);
        if (id < 0 || (uint64_t)id > UINT32_MAX)
            return false;
        if (id_out)
            *id_out = (uint32_t)id;
        return true;
    }

    if (!json_is_string(id_val))
        return false;

    id_str = json_string_value(id_val);
    if (!id_str || !id_str[0] || id_str[0] == '-')
        return false;

    parsed = strtoul(id_str, &endptr, 10);
    if (endptr == id_str || *endptr != '\0' || parsed > UINT32_MAX)
        return false;

    if (id_out)
        *id_out = (uint32_t)parsed;
    return true;
}

static bool stratum_send_json_message(struct stratum_ctx *sctx, json_t *val)
{
    char *line;
    bool ret;

    if (!val)
        return false;

    line = json_dumps(val, 0);
    if (!line)
        return false;

    ret = stratum_send_line(sctx, line);
    free(line);
    return ret;
}

static bool stratum_send_rpc_result(struct stratum_ctx *sctx, json_t *id, json_t *result)
{
    json_t *reply;
    bool ret;

    if (!result)
        return false;
    /* No id = a notification: nothing to answer, and nothing wrong with the
     * session (a ping/get_version without an id used to be fatal). */
    if (!id || json_is_null(id)) {
        json_decref(result);
        return true;
    }

    reply = json_object();
    if (!reply) {
        json_decref(result);
        return false;
    }

    if (json_object_set(reply, "id", id) != 0) {
        json_decref(result);
        json_decref(reply);
        return false;
    }
    json_object_set_new(reply, "error", json_null());
    json_object_set_new(reply, "result", result);
    ret = stratum_send_json_message(sctx, reply);
    json_decref(reply);
    return ret;
}

static bool stratum_send_rpc_bool_result(struct stratum_ctx *sctx, json_t *id, bool result)
{
    return stratum_send_rpc_result(sctx, id, result ? json_true() : json_false());
}

static bool stratum_send_rpc_string_result(struct stratum_ctx *sctx, json_t *id, const char *result)
{
    json_t *json_result = json_string(result ? result : "");

    if (!json_result)
        return false;

    return stratum_send_rpc_result(sctx, id, json_result);
}

static bool stratum_send_rpc_error(struct stratum_ctx *sctx, json_t *id, int code, const char *message)
{
    json_t *reply;
    json_t *error;
    bool ret;

    if (!id || json_is_null(id))
        return false;

    reply = json_object();
    error = json_object();
    if (!reply || !error) {
        if (reply)
            json_decref(reply);
        if (error)
            json_decref(error);
        return false;
    }

    if (json_object_set(reply, "id", id) != 0) {
        json_decref(error);
        json_decref(reply);
        return false;
    }
    json_object_set_new(reply, "result", json_false());
    json_object_set_new(error, "code", json_integer(code));
    json_object_set_new(error, "message", json_string(message ? message : "error"));
    json_object_set_new(reply, "error", error);
    ret = stratum_send_json_message(sctx, reply);
    json_decref(reply);
    return ret;
}

uint32_t stratum_submit_id_next(struct stratum_ctx *sctx)
{
    uint32_t id = 0;

    pthread_mutex_lock(&sctx->submit_lock);
    if (sctx->next_submit_id < 10)
        sctx->next_submit_id = 10;
    id = sctx->next_submit_id++;
    pthread_mutex_unlock(&sctx->submit_lock);

    return id;
}

static int submit_id_timeout_seconds(const struct stratum_ctx *sctx)
{
    int timeout = miner_get_pool_timeout(sctx->pooln);

    return timeout > 0 ? timeout : 1;
}

static unsigned int submit_id_reap_stale_locked(struct stratum_ctx *sctx, time_t now, int timeout_seconds)
{
    unsigned int reaped = 0;

    for (int slot = 0; slot < MAX_PENDING_SUBMITS; slot++) {
        struct pending_submit *pending = &sctx->pending_submits[slot];

        if (!pending->used)
            continue;
        if (pending->queued_at == 0)
            continue;
        if (now < pending->queued_at)
            continue;
        if ((int)(now - pending->queued_at) < timeout_seconds)
            continue;

        pending->used = false;
        pending->queued_at = 0;
        reaped++;
    }

    return reaped;
}

static void submit_id_request_reconnect(struct stratum_ctx *sctx, const char *label, const char *reason)
{
    if (__atomic_exchange_n(&sctx->reconnect_requested, 1, __ATOMIC_ACQ_REL) != 0)
        return;

    applog(LOG_WARNING, "%s %s, forcing reconnect to recover share submission", label, reason);
    stratum_request_shutdown(sctx);
}

enum submit_reserve_result { SUBMIT_RESERVED, SUBMIT_TABLE_FULL, SUBMIT_STALE };

static enum submit_reserve_result submit_id_reserve(struct stratum_ctx *sctx, uint32_t id,
    double sharediff, int thread_id, uint32_t restart_generation, const char *label)
{
    bool stored = false;
    time_t now;
    unsigned int reaped = 0;

    pthread_mutex_lock(&sctx->submit_lock);
    /* A share from a session that has already ended must not take a slot:
     * the disconnect clears the table under this lock AFTER bumping the
     * generation, so an entry reserved here once the clear is done would
     * belong to no session and could only age into a reaper reconnect of the
     * healthy new one. Checked under the lock, against that ordering. */
    if (miner_work_restart_requested(restart_generation)) {
        pthread_mutex_unlock(&sctx->submit_lock);
        return SUBMIT_STALE;
    }
    now = stratum_monotonic_seconds();   /* an NTP step must not age them */
    reaped = submit_id_reap_stale_locked(sctx, now, submit_id_timeout_seconds(sctx));
    for (int slot = 0; slot < MAX_PENDING_SUBMITS; slot++) {
        if (sctx->pending_submits[slot].used)
            continue;

        sctx->pending_submits[slot].id = id;
        sctx->pending_submits[slot].sharediff = sharediff;
        sctx->pending_submits[slot].thread_id = thread_id;
        sctx->pending_submits[slot].queued_at = now;
        sctx->pending_submits[slot].used = true;
        stored = true;
        break;
    }
    pthread_mutex_unlock(&sctx->submit_lock);

    if (reaped > 0) {
        applog(LOG_WARNING, "Reaped %u stale pending submit(s) before reserving id %u", reaped, id);
        submit_id_request_reconnect(sctx, label, "timed out waiting for submit replies");
    }

    return stored ? SUBMIT_RESERVED : SUBMIT_TABLE_FULL;
}

/* Called by the message loop per line and per receive timeout: a submit the
 * pool never answered must force the recovery reconnect even when no further
 * share comes to reap it in submit_id_reserve (a slow miner, or a pool that
 * raised the difficulty) -- otherwise a pool that keeps sending jobs but
 * swallows submits held the session forever. Returns false when it asked
 * for a reconnect. */
bool stratum_check_pending_submits(struct stratum_ctx *sctx)
{
    unsigned int reaped;

    pthread_mutex_lock(&sctx->submit_lock);
    reaped = submit_id_reap_stale_locked(sctx, stratum_monotonic_seconds(),
                                         submit_id_timeout_seconds(sctx));
    pthread_mutex_unlock(&sctx->submit_lock);
    if (reaped == 0)
        return true;
    applog(LOG_WARNING, "Reaped %u pending submit(s) the pool never answered", reaped);
    submit_id_request_reconnect(sctx, "Stratum", "timed out waiting for submit replies");
    return false;
}

static void submit_id_release(struct stratum_ctx *sctx, uint32_t id)
{
    pthread_mutex_lock(&sctx->submit_lock);
    for (int slot = 0; slot < MAX_PENDING_SUBMITS; slot++) {
        if (!sctx->pending_submits[slot].used || sctx->pending_submits[slot].id != id)
            continue;

        sctx->pending_submits[slot].used = false;
        sctx->pending_submits[slot].queued_at = 0;
        break;
    }
    pthread_mutex_unlock(&sctx->submit_lock);
}

#ifdef PRIMO_TEST_HOOKS
#include <unistd.h>
/* Test-hook builds only: PRIMO_TEST_SEND_DELAY_MS=<ms> stalls every share
 * between its reservation and the socket send, so a reconnect lands there and
 * the send path's own session check (stratum_send_share_line) is what drops it. */
static void test_send_delay(void)
{
    static const int ms = getenv("PRIMO_TEST_SEND_DELAY_MS") ? atoi(getenv("PRIMO_TEST_SEND_DELAY_MS")) : 0;
    if (ms <= 0)
        return;
    static bool logged;   /* racy once-flag: a duplicate line is harmless */
    if (!logged) {
        logged = true;
        applog(LOG_WARNING, "TEST HOOK: sends delayed %d ms", ms);
    }
    usleep((useconds_t)ms * 1000);
}
#endif

bool stratum_send_submit(struct stratum_ctx *sctx, const char *line, uint32_t submit_id, double sharediff,
    int thread_id, uint32_t restart_generation, const char *label)
{
    enum submit_reserve_result reserved =
        submit_id_reserve(sctx, submit_id, sharediff, thread_id, restart_generation, label);
    if (reserved == SUBMIT_STALE) {
        applog(LOG_INFO, "%s share dropped: its session or job ended before it was sent", label);
        return false;
    }
    if (reserved == SUBMIT_TABLE_FULL) {
        applog(LOG_WARNING,
               "%s pending submit queue is full (%d entries), dropping share submission id %u",
               label, MAX_PENDING_SUBMITS, submit_id);
        submit_id_request_reconnect(sctx, label, "pending submit queue is full");
        return false;
    }

#ifdef PRIMO_TEST_HOOKS
    test_send_delay();
#endif
    enum stratum_send_result sent = stratum_send_share_line(sctx, line, restart_generation);
    if (sent == STRATUM_SEND_STALE) {
        submit_id_release(sctx, submit_id);
        applog(LOG_INFO, "%s share dropped at the socket: its session or job ended before it was sent", label);
        return false;
    }
    if (sent != STRATUM_SEND_OK) {
        submit_id_release(sctx, submit_id);
        applog(LOG_ERR, "Could not send reserved share from %s", label);
        return false;
    }

    return true;
}

static bool submit_id_take_metadata(struct stratum_ctx *sctx, uint32_t id, double *sharediff, int *thread_id)
{
    bool found = false;

    pthread_mutex_lock(&sctx->submit_lock);
    for (int slot = 0; slot < MAX_PENDING_SUBMITS; slot++) {
        if (!sctx->pending_submits[slot].used || sctx->pending_submits[slot].id != id)
            continue;

        *sharediff = sctx->pending_submits[slot].sharediff;
        *thread_id = sctx->pending_submits[slot].thread_id;
        sctx->pending_submits[slot].used = false;
        sctx->pending_submits[slot].queued_at = 0;
        found = true;
        break;
    }
    pthread_mutex_unlock(&sctx->submit_lock);

    return found;
}

static bool stratum_parse_response_view(json_t *val, struct stratum_response_view *msg)
{
    json_t *id_val = json_object_get(val, "id");
    const char *method = json_string_value(json_object_get(val, "method"));

    memset(msg, 0, sizeof(*msg));

    if (method || !stratum_parse_rpc_id(id_val, &msg->id))
        return false;

    msg->result = json_object_get(val, "result");
    msg->error = json_object_get(val, "error");
    return true;
}

/* The pool's error text, made printable into buf (NULL if none). */
static const char *stratum_get_reject_reason(json_t *err_val, char *buf, size_t buf_len)
{
    const char *text;

    if (!err_val)
        return NULL;

    /* Monero dialect: error is an object {"code":-1,"message":"..."} */
    if (json_is_object(err_val))
        text = json_string_value(json_object_get(err_val, "message"));
    else if (!json_is_array(err_val) || json_array_size(err_val) <= 1)
        return NULL;
    else
        text = json_string_value(json_array_get(err_val, 1));
    return text ? stratum_printable(text, buf, buf_len) : NULL;
}

/* A well-formed JSON object that carries neither a usable request id nor a
 * method: nothing to correlate it with, and nothing to dispatch. Some
 * nomp/yiimp forks and stratum proxies emit {"id":null,"result":null,
 * "error":null} acks, or {"id":null,"error":[...]} warnings such as a rate
 * limit notice. Treating those as a protocol failure tore the connection
 * down (and restarted every mining thread) over a message that costs us
 * nothing to ignore, so drop it like the uncorrelated-id path does — but
 * surface an error text if there is one, because a pool ban warning is worth
 * showing the user. */
static void stratum_log_unidentified_response(json_t *val)
{
    char reason_buf[256];
    const char *reason = stratum_get_reject_reason(json_object_get(val, "error"), reason_buf,
                                                   sizeof(reason_buf));

    if (reason)
        applog(LOG_WARNING, "Pool message: %s", reason);

    if (opt_debug) {
        char *dump = json_dumps(val, JSON_COMPACT | JSON_ENCODE_ANY);
        applog(LOG_DEBUG, "Ignoring stratum response with no usable id: %.512s%s",
               dump ? dump : "(unprintable)",
               (dump && strlen(dump) > 512) ? " ..." : "");
        free(dump);
    }
}

static bool stratum_handle_submit_response(struct stratum_ctx *sctx,
    const struct stratum_response_view *response)
{
    uint32_t accepted_count = 0;
    uint32_t rejected_count = 0;
    double sharediff = 0.0;
    int thread_id = -1;

    bool have_metadata = submit_id_take_metadata(sctx, response->id, &sharediff, &thread_id);
    if (!have_metadata) {
        /* No pending submit matches this id: a duplicate, unsolicited, or
         * otherwise uncorrelated response. Counting it would corrupt the
         * accepted/rejected totals (API, final stats, per-pool counters)
         * with shares that were never submitted — log and drop instead. */
        applog(LOG_WARNING,
               "Ignoring uncorrelated stratum response id %u (result=%s)",
               response->id, json_is_true(response->result) ? "true" : "false/other");
        return true;
    }

    /* A spec-compliant pool always sends an explicit result on a submit reply.
     * Treat a missing result as a rejection (json_is_true(NULL) is false) rather
     * than a fatal protocol error — an out-of-spec reject shouldn't cycle the
     * whole connection. */
    /* Monero dialect: an accepted submit returns {"status":"OK"} instead of
     * boolean true. */
    bool result_ok = json_is_true(response->result);
    if (!result_ok && json_is_object(response->result)) {
        const char *status =
            json_string_value(json_object_get(response->result, "status"));
        result_ok = status && strcasecmp(status, "OK") == 0;
    }

    /* Dev-slice shares stay out of ALL user-facing counters — not just the
     * global totals (excluded inside stratum_update_share_stats) but also
     * the per-thread stats the threads API reports. Logging the unchanged
     * user totals here would read "Accepted share 0/0"; label the share as
     * dev-fee instead. The hidden pool's own per-pool counters (bumped by
     * stratum_update_share_stats) still record it for log validation. */
    if (devfee_is_dev_pool(sctx->pooln)) {
        stratum_update_share_stats(sctx->pooln, result_ok, NULL, NULL);
        if (result_ok) {
            applog(LOG_NOTICE, "%sAccepted%s dev-fee share (diff %.3f)",
                   CL_GRN, CL_N, sharediff);
        } else {
            applog(LOG_WARNING, "%sRejected%s dev-fee share", CL_RED, CL_N);
            char reason_buf[256];
            const char *reason = stratum_get_reject_reason(response->error, reason_buf,
                                                           sizeof(reason_buf));
            if (reason)
                applog(LOG_WARNING, "Reject reason: %s", reason);
        }
        return true;
    }

    if (result_ok) {
        miner_record_thread_share_result(thread_id, true);
        stratum_update_share_stats(sctx->pooln, true, &accepted_count, &rejected_count);
        applog(LOG_NOTICE, "%sAccepted%s share %u/%u (diff %.3f)",
               CL_GRN, CL_N, accepted_count, accepted_count + rejected_count, sharediff);
        return true;
    }

    miner_record_thread_share_result(thread_id, false);
    stratum_update_share_stats(sctx->pooln, false, &accepted_count, &rejected_count);
    applog(LOG_WARNING, "%sRejected%s share %u/%u",
           CL_RED, CL_N, accepted_count, accepted_count + rejected_count);

    char reason_buf[256];
    const char *reason = stratum_get_reject_reason(response->error, reason_buf, sizeof(reason_buf));
    if (reason)
        applog(LOG_WARNING, "Reject reason: %s", reason);

    return true;
}

static bool stratum_set_difficulty(struct stratum_ctx *sctx, json_t *params)
{
    double diff = json_number_value(json_array_get(params, 0));

    if (diff <= 0.0)
        return false;

    stratum_store_next_diff(sctx, diff);
    return true;
}

static bool stratum_reconnect(struct stratum_ctx *sctx, json_t *params)
{
    json_t *port_val = json_array_get(params, 1);
    const char *host = json_string_value(json_array_get(params, 0));
    char *url = NULL;
    int port;
    size_t url_len;
    bool ret = false;

    /* No host and no port (empty params, or nulls) = reconnect to the same
     * server; the request used to fail the host/port check below and end
     * the session as a protocol error (retry pause, or failover). */
    if ((!host || !host[0]) && (!port_val || json_is_null(port_val))) {
        applog(LOG_NOTICE, "Pool requested a reconnect to the same server");
        sctx->reconnect_untried = true;
        __atomic_store_n(&sctx->reconnect_requested, 1, __ATOMIC_RELEASE);
        stratum_disconnect(sctx);
        return true;
    }

    /* Strict port parsing: atoi accepted trailing garbage ("3333junk") and
     * a plain (int) narrowing could wrap a huge JSON integer INTO the valid
     * range — a malformed redirect must be rejected, not reinterpreted. */
    if (json_is_string(port_val)) {
        const char *port_str = json_string_value(port_val);
        char *end = NULL;
        long parsed = port_str ? strtol(port_str, &end, 10) : 0;
        port = (port_str && end && *end == '\0' && end != port_str &&
                parsed > 0 && parsed <= 65535) ? (int)parsed : 0;
    } else if (json_is_integer(port_val)) {
        json_int_t parsed = json_integer_value(port_val);
        port = (parsed > 0 && parsed <= 65535) ? (int)parsed : 0;
    } else {
        port = 0;
    }
    if (!host || !host[0] || port <= 0 || port > 65535) {
        applog(LOG_ERR, "client.reconnect: missing or invalid host/port");
        goto out;
    }
    /* A host name or an IP literal, nothing else: the host goes into the URL
     * and every later log line that prints it (a pool could otherwise put
     * terminal escapes or a newline there, or a '/' or '@' that changes how
     * the URL parses). */
    if (strlen(host) > 253 || strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                           "0123456789.-_:[]") != strlen(host)) {
        char shown[64];
        applog(LOG_ERR, "client.reconnect: invalid host '%s'", stratum_printable(host, shown, sizeof(shown)));
        goto out;
    }
    /* Remember where the redirect came from (the first one, if they
     * chain): a target that turns out dead must not strand the slot. */
    if (!sctx->redirect_from && sctx->url && !(sctx->redirect_from = strdup(sctx->url)))
        goto out;

    url_len = 34 + strlen(host);
    url = (char *)malloc(url_len);
    if (!url)
        goto out;
    /* Preserve the transport: a TLS pool redirecting us must stay TLS. A bare
     * IPv6 literal needs brackets, or its colons read as the port. */
    {
        bool bracket = strchr(host, ':') && host[0] != '[';
        snprintf(url, url_len, "%s://%s%s%s:%d",
                 sctx->use_tls ? "stratum+ssl" : "stratum+tcp",
                 bracket ? "[" : "", host, bracket ? "]" : "", port);
    }
    if (!stratum_set_url(sctx, url))
        goto out;

    /* Keep the pool table in step with the session: failover logs, the API
     * pool listing and dev-fee return messages all print pools[].url, and
     * leaving the pre-redirect URL there makes them name a host this
     * session is no longer talking to (connects use sctx->url). */
    if (sctx->pooln >= 0 && sctx->pooln < num_pools) {
        struct pool_infos *pool = &pools[sctx->pooln];
        const char *short_url = pool_url_label(url);
        pthread_mutex_lock(&stratum_work_lock);
        snprintf(pool->url, sizeof(pool->url), "%s", url);
        snprintf(pool->short_url, sizeof(pool->short_url), "%s", short_url);
        pthread_mutex_unlock(&stratum_work_lock);
    }

    applog(LOG_NOTICE, "Pool requested a connection redirect to %s", pool_url_log(sctx->url).s);
    sctx->reconnect_untried = true;
    __atomic_store_n(&sctx->reconnect_requested, 1, __ATOMIC_RELEASE);
    stratum_disconnect(sctx);
    ret = true;

out:
    free(url);
    return ret;
}

/* A connect to a client.reconnect target failed: go back to the URL in use
 * before the redirect (pools[].url too, which stratum_reconnect rewrote).
 * Returns true when it did. */
bool stratum_revert_redirect(struct stratum_ctx *sctx)
{
    char *from = sctx->redirect_from;

    if (!from)
        return false;
    sctx->redirect_from = NULL;
    applog(LOG_WARNING, "Redirect target %s unreachable, returning to %s",
           pool_url_log(sctx->url).s, pool_url_log(from).s);
    if (stratum_set_url(sctx, from) && sctx->pooln >= 0 && sctx->pooln < num_pools) {
        struct pool_infos *pool = &pools[sctx->pooln];
        /* `from` is the configured URL and may carry user:password@. */
        const char *short_url = pool_url_label(from);
        pthread_mutex_lock(&stratum_work_lock);
        snprintf(pool->url, sizeof(pool->url), "%s", from);
        snprintf(pool->short_url, sizeof(pool->short_url), "%s", short_url);
        pthread_mutex_unlock(&stratum_work_lock);
    }
    free(from);
    return true;
}

static bool stratum_pong(struct stratum_ctx *sctx, json_t *id)
{
    return stratum_send_rpc_string_result(sctx, id, "pong");
}

static bool stratum_show_message(struct stratum_ctx *sctx, json_t *id, json_t *params)
{
    const char *message = json_string_value(json_array_get(params, 0));
    if (message && message[0]) {
        char symbol[32];
        unsigned int height = 0;
        if (sscanf(message, "equihash %31s block %u", symbol, &height) == 2 && height) {
            bool updated = false;
            char job_id[128];
            pthread_mutex_lock(&stratum_work_lock);
            sctx->job.height = (uint32_t)height;
            if (sctx->job.job_id) {
                snprintf(job_id, sizeof(job_id), "%s", sctx->job.job_id);
                updated = stratum_update_active_work_height_locked(sctx->pooln, job_id, height);
            }
            pthread_mutex_unlock(&stratum_work_lock);
            if (updated && !opt_quiet)
                applog(LOG_INFO, "Active job height is now %u", height);
            if (opt_debug)
                applog(LOG_DEBUG, "Pool message identifies block %u for %s", height, symbol);
        }
        char visible[512];
        applog(LOG_NOTICE, "Message from pool: %s", stratum_printable(message, visible, sizeof(visible)));
    }
    if (!id || json_is_null(id))
        return stratum_send_rpc_bool_result(sctx, id, true);
    json_t *reply = json_object();
    if (!reply)
        return false;
    if (json_object_set(reply, "id", id) != 0 ||
        json_object_set_new(reply, "error", json_null()) != 0 ||
        json_object_set_new(reply, "result", json_true()) != 0) {
        json_decref(reply);
        return false;
    }
    bool sent = stratum_send_json_message(sctx, reply);
    json_decref(reply);
    return sent;
}

static bool stratum_get_algo(struct stratum_ctx *sctx, json_t *id)
{
    return stratum_send_rpc_string_result(sctx, id, algo_names[opt_algo]);
}

static bool stratum_get_version(struct stratum_ctx *sctx, json_t *id)
{
    return stratum_send_rpc_string_result(sctx, id, USER_AGENT);
}

static enum stratum_message_status stratum_handle_notify_method(const struct stratum_method_ctx *ctx)
{
    return stratum_status_from_bool(ctx->ops->handle_notify(ctx->sctx, ctx->params));
}

static enum stratum_message_status stratum_handle_ping_method(const struct stratum_method_ctx *ctx)
{
    if (opt_debug)
        applog(LOG_DEBUG, "Pool ping");
    return stratum_status_from_bool(stratum_pong(ctx->sctx, ctx->id));
}

static enum stratum_message_status stratum_handle_set_difficulty_method(const struct stratum_method_ctx *ctx)
{
    return stratum_status_from_bool(stratum_set_difficulty(ctx->sctx, ctx->params));
}

static enum stratum_message_status stratum_handle_set_target_method(const struct stratum_method_ctx *ctx)
{
    if (!ctx->ops->handle_set_target) {
        if (opt_debug)
            applog(LOG_DEBUG, "Ignoring mining.set_target for non-Verus protocol");
        return STRATUM_MESSAGE_IGNORED;
    }

    /* Only commit the session to the Verus protocol once the target actually
     * validates; flipping the flag before validation would route subsequent
     * notifies to the Verus handler even if this set_target was malformed. */
    if (!ctx->ops->handle_set_target(ctx->sctx, ctx->params))
        return STRATUM_MESSAGE_FATAL;
    stratum_is_verus_protocol_store(ctx->sctx, true);
    return STRATUM_MESSAGE_OK;
}

static enum stratum_message_status stratum_handle_set_extranonce_method(const struct stratum_method_ctx *ctx)
{
    /* Some pools (seen live on a production pool, 2026-10-17) answer
     * mining.extranonce.subscribe with a set_extranonce that carries ONLY
     * extranonce1. The extranonce2 size was already negotiated at subscribe,
     * so keep it rather than treating the message as a fatal protocol error
     * (which put the miner in a reconnect loop). Subscribe-time parsing
     * stays strict. */
    json_t *xn2_val = json_array_get(ctx->params, 1);
    /* Not for Verus: there the size follows the new extranonce1 (they fill
     * 32 bytes together), which stratum_parse_extranonce derives itself. */
    bool verus = opt_algo == ALGO_VERUS || stratum_is_verus_protocol_load(ctx->sctx);
    if (!verus && (!xn2_val || json_is_null(xn2_val)) && ctx->sctx->xnonce2_size > 0) {
        json_t *patched = json_array();
        bool ok = patched &&
                  json_array_append(patched, json_array_get(ctx->params, 0)) == 0 &&
                  json_array_append_new(patched, json_integer((json_int_t)ctx->sctx->xnonce2_size)) == 0 &&
                  stratum_parse_extranonce(ctx->sctx, patched, 0);
        if (patched)
            json_decref(patched);
        return stratum_status_from_bool(ok);
    }
    return stratum_status_from_bool(stratum_parse_extranonce(ctx->sctx, ctx->params, 0));
}

static enum stratum_message_status stratum_handle_reconnect_method(const struct stratum_method_ctx *ctx)
{
    return stratum_status_from_bool(stratum_reconnect(ctx->sctx, ctx->params));
}

static enum stratum_message_status stratum_handle_show_message_method(const struct stratum_method_ctx *ctx)
{
    return stratum_status_from_bool(stratum_show_message(ctx->sctx, ctx->id, ctx->params));
}

static enum stratum_message_status stratum_handle_get_algo_method(const struct stratum_method_ctx *ctx)
{
    if (opt_debug)
        applog(LOG_DEBUG, "Pool requested client algorithm");
    return stratum_status_from_bool(stratum_get_algo(ctx->sctx, ctx->id));
}

static enum stratum_message_status stratum_handle_get_version_method(const struct stratum_method_ctx *ctx)
{
    return stratum_status_from_bool(stratum_get_version(ctx->sctx, ctx->id));
}

static const struct stratum_method_handler stratum_method_handlers[] = {
    { "mining.notify", stratum_handle_notify_method },
    /* Monero dialect: new work is pushed as method "job" with the job object
     * as params; routed through the same ops->handle_notify. */
    { "job", stratum_handle_notify_method },
    { "mining.ping", stratum_handle_ping_method },
    { "mining.set_difficulty", stratum_handle_set_difficulty_method },
    { "mining.set_target", stratum_handle_set_target_method },
    { "mining.set_extranonce", stratum_handle_set_extranonce_method },
    { "client.reconnect", stratum_handle_reconnect_method },
    { "client.get_algo", stratum_handle_get_algo_method },
    { "client.get_version", stratum_handle_get_version_method },
    { "client.show_message", stratum_handle_show_message_method },
};

static const struct stratum_method_handler *find_stratum_method_handler(const char *method)
{
    size_t count = sizeof(stratum_method_handlers) / sizeof(stratum_method_handlers[0]);

    for (size_t i = 0; i < count; i++) {
        if (!strcasecmp(method, stratum_method_handlers[i].name))
            return &stratum_method_handlers[i];
    }

    return NULL;
}

static enum stratum_message_status stratum_handle_method_value(struct stratum_ctx *sctx, json_t *val)
{
    json_t *id = json_object_get(val, "id");
    json_t *params = json_object_get(val, "params");
    const char *method = json_string_value(json_object_get(val, "method"));
    const struct stratum_protocol_ops *ops = stratum_get_protocol_ops(sctx);
    const struct stratum_method_handler *handler;
    struct stratum_method_ctx ctx;

    if (!method)
        return STRATUM_MESSAGE_FATAL;

    char shown_method[64];
    if (opt_debug)
        applog(LOG_DEBUG, "Stratum method: %s", stratum_printable(method, shown_method, sizeof(shown_method)));

    handler = find_stratum_method_handler(method);
    if (!handler) {
        if (opt_debug)
            applog(LOG_DEBUG, "Unrecognized Stratum method: %s",
                   stratum_printable(method, shown_method, sizeof(shown_method)));
        if (!id || json_is_null(id))
            return STRATUM_MESSAGE_IGNORED;
        return stratum_send_rpc_error(sctx, id, -32601, "Method not found")
            ? STRATUM_MESSAGE_IGNORED
            : STRATUM_MESSAGE_FATAL;
    }

    ctx.sctx = sctx;
    ctx.id = id;
    ctx.params = params;
    ctx.ops = ops;
    return handler->handle(&ctx);
}

static enum stratum_message_status stratum_handle_response_value(struct stratum_ctx *sctx, json_t *val)
{
    struct stratum_response_view response;

    if (!stratum_parse_response_view(val, &response)) {
        stratum_log_unidentified_response(val);
        return STRATUM_MESSAGE_IGNORED;
    }
    if (response.id < 10)
        return STRATUM_MESSAGE_IGNORED;

    return stratum_handle_submit_response(sctx, &response)
        ? STRATUM_MESSAGE_OK
        : STRATUM_MESSAGE_FATAL;
}

static enum stratum_message_status stratum_dispatch_json_message(struct stratum_ctx *sctx, json_t *val)
{
    if (json_string_value(json_object_get(val, "method")))
        return stratum_handle_method_value(sctx, val);

    return stratum_handle_response_value(sctx, val);
}

bool stratum_handle_json_message(struct stratum_ctx *sctx, json_t *val)
{
    return stratum_dispatch_json_message(sctx, val) != STRATUM_MESSAGE_FATAL;
}

bool stratum_handle_message(struct stratum_ctx *sctx, const char *s)
{
    json_error_t err;
    json_t *val = JSON_LOADS(s, &err);
    enum stratum_message_status status;

    if (!val) {
        applog(LOG_ERR, "Received invalid JSON at line %d %s", err.line, err.text);
        return false;
    }

    status = stratum_dispatch_json_message(sctx, val);
    json_decref(val);
    return status != STRATUM_MESSAGE_FATAL;
}
