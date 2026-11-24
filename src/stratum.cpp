/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
/*
 * Shared stratum protocol selection and utility helpers for Primo ARM Miner.
 *
 * This file keeps the common encoding and target-conversion helpers used by
 * both the standard and Verus stratum front ends.
 * Substantially rewritten on 2026-03-16 from earlier GPL-licensed mining
 * software ancestry. See LICENSE and PROVENANCE.md.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "miner.h"
#include "stratum_internal.h"

static int decode_hex_nibble(char ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

static const struct stratum_protocol_ops standard_protocol_ops = {
    .handle_notify = stratum_notify_standard,
    .handle_set_target = NULL,
    .submit_share = stratum_submit_standard,
};

static const struct stratum_protocol_ops verus_protocol_ops = {
    .handle_notify = verus_stratum_notify,
    .handle_set_target = verus_stratum_set_target,
    .submit_share = verus_stratum_submit,
};

#ifdef PRIMO_RANDOMX
static const struct stratum_protocol_ops xmr_protocol_ops = {
    .handle_notify = xmr_stratum_handle_job_notify,
    .handle_set_target = NULL,
    .submit_share = xmr_stratum_submit,
    .idle_keepalive = xmr_stratum_keepalive,
};
#endif

const struct stratum_protocol_ops *stratum_get_protocol_ops(const struct stratum_ctx *sctx)
{
    if (opt_algo == ALGO_VERUS || stratum_is_verus_protocol_load(sctx))
        return &verus_protocol_ops;

#ifdef PRIMO_RANDOMX
    if (opt_algo == ALGO_RANDOMX)
        return &xmr_protocol_ops;
#endif

    return &standard_protocol_ops;
}

bool stratum_json_array_append_string(json_t *array, const char *value)
{
    json_t *string_val;

    if (!array)
        return false;

    string_val = json_string(value ? value : "");
    if (!string_val)
        return false;

    return json_array_append_new(array, string_val) == 0;
}

bool stratum_decode_hex_field(void *output, const char *hexstr, size_t len, const char *context,
    const char *field_name)
{
    if (!hex2bin(output, hexstr, len)) {
        if (context && context[0])
            applog(LOG_ERR, "%s: invalid %s", context, field_name ? field_name : "field");
        else
            applog(LOG_ERR, "Invalid %s", field_name ? field_name : "field");
        return false;
    }

    return true;
}

/* struct work's job_id field is a fixed char[128] (include/miner.h). A job_id
 * at or beyond that length would be silently truncated by the later
 * snprintf(new_work->job_id, sizeof(new_work->job_id), "%s", ...) in each
 * protocol's build_*_work(), desyncing the ID we submit shares against from
 * what the pool tracks - exactly the failure mode the historical ccminer
 * "+8 skip" bug caused (100% rejects), just via truncation instead of an
 * offset. Reject the job update instead of silently mining against an ID we
 * already know we can't correctly round-trip. */
bool stratum_check_job_id_length(const char *job_id, const char *context)
{
    size_t max_len = sizeof(((struct work *)0)->job_id) - 1; /* reserve the NUL */

    if (!job_id)
        return true;
    if (strlen(job_id) > max_len) {
        applog(LOG_ERR, "%s: job_id too long (%zu chars, max %zu) - rejecting this job update",
               context && context[0] ? context : "Stratum notify", strlen(job_id), max_len);
        return false;
    }
    /* The id is logged, shown by the API and echoed in submits: control
     * bytes (terminal escapes) make it malformed. */
    for (const unsigned char *p = (const unsigned char *)job_id; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) {
            applog(LOG_ERR, "%s: job_id with control characters - rejecting this job update",
                   context && context[0] ? context : "Stratum notify");
            return false;
        }
    }
    return true;
}

/* Copy pool-supplied text for the log with control bytes replaced, so a
 * pool message cannot drive the terminal. Returns out. */
const char *stratum_printable(const char *s, char *out, size_t out_len)
{
    size_t i = 0;

    if (!out || out_len == 0)
        return "";
    for (; s && s[i] && i + 1 < out_len; i++) {
        unsigned char c = (unsigned char)s[i];
        out[i] = (c < 0x20 || c == 0x7f) ? '?' : (char)c;
    }
    out[i] = '\0';
    return out;
}

/* json_object_set_new() steals the reference to *value and decrements it even
 * on failure. Null the caller's handle up-front so the error-cleanup path can
 * never double-decref the (now freed or owned) value. Returns 0 on success. */
static int stratum_object_set_steal(json_t *obj, const char *key, json_t **value)
{
    json_t *v = *value;
    *value = NULL;
    return json_object_set_new(obj, key, v);
}

/* jsonrpc: NULL, or the "jsonrpc" member's value (the Monero dialect sends
 * "2.0"). Steals the params reference. */
static char *stratum_build_request_line_jsonrpc(const char *method, uint32_t id, json_t *params,
                                                const char *jsonrpc)
{
    json_t *request = NULL;
    json_t *id_val = NULL;
    json_t *method_val = NULL;
    json_t *jsonrpc_val = NULL;
    char *line = NULL;

    if (!method || !params) {
        if (params)
            json_decref(params);
        return NULL;
    }

    request = json_object();
    id_val = json_integer(id);
    method_val = json_string(method);
    if (!request || !id_val || !method_val)
        goto out;

    if (stratum_object_set_steal(request, "id", &id_val) != 0)
        goto out;

    if (jsonrpc) {
        jsonrpc_val = json_string(jsonrpc);
        if (!jsonrpc_val || stratum_object_set_steal(request, "jsonrpc", &jsonrpc_val) != 0)
            goto out;
    }

    if (stratum_object_set_steal(request, "method", &method_val) != 0)
        goto out;

    if (stratum_object_set_steal(request, "params", &params) != 0)
        goto out;

    line = json_dumps(request, 0);

out:
    if (id_val)
        json_decref(id_val);
    if (jsonrpc_val)
        json_decref(jsonrpc_val);
    if (method_val)
        json_decref(method_val);
    if (params)
        json_decref(params);
    if (request)
        json_decref(request);

    return line;
}

char *stratum_build_request_line(const char *method, uint32_t id, json_t *params)
{
    return stratum_build_request_line_jsonrpc(method, id, params, NULL);
}

/* Like stratum_build_request_line but with the "jsonrpc":"2.0" member the
 * Monero pool dialect expects; NULL params send an empty object. Steals the
 * params reference. */
char *xmr_build_request_line(const char *method, uint32_t id, json_t *params)
{
    return stratum_build_request_line_jsonrpc(method, id, params ? params : json_object(), "2.0");
}

char *stratum_build_submit_request_line(uint32_t submit_id, const char *user, const char *job_id,
    const char *param2, const char *param3, const char *param4)
{
    json_t *params = json_array();

    if (!params)
        return NULL;
    if (!stratum_json_array_append_string(params, user) ||
        !stratum_json_array_append_string(params, job_id) ||
        !stratum_json_array_append_string(params, param2) ||
        !stratum_json_array_append_string(params, param3) ||
        !stratum_json_array_append_string(params, param4)) {
        json_decref(params);
        return NULL;
    }

    return stratum_build_request_line("mining.submit", submit_id, params);
}

void cbin2hex(char *out, const char *in, size_t len)
{
    static const char digits[] = "0123456789abcdef";
    if (!out)
        return;
    for (size_t i = 0; i < len; ++i) {
        unsigned char byte = (unsigned char)in[i];
        out[2 * i] = digits[byte >> 4];
        out[2 * i + 1] = digits[byte & 15];
    }
    out[2 * len] = '\0';
}

char *bin2hex(const unsigned char *in, size_t len)
{
    char *text = (char *)malloc(2 * len + 1);
    if (text)
        cbin2hex(text, (const char *)in, len);
    return text;
}

bool hex2bin(void *output, const char *hexstr, size_t len)
{
    unsigned char *bytes = (unsigned char *)output;
    for (size_t i = 0; i < len; ++i) {
        const char *pair = hexstr + 2 * i;
        if (!pair[0])
            return false;
        if (!pair[1]) {
            applog(LOG_ERR, "Hexadecimal input ends halfway through a byte");
            return false;
        }
        int high = decode_hex_nibble(pair[0]);
        int low = decode_hex_nibble(pair[1]);
        if (high < 0 || low < 0) {
            char invalid[3] = {pair[0], pair[1], '\0'};
            applog(LOG_ERR, "Cannot decode hexadecimal byte %s", invalid);
            return false;
        }
        bytes[i] = (unsigned char)((high << 4) | low);
    }
    return hexstr[2 * len] == '\0';
}

void diff_to_target(uint32_t *target, double diff)
{
    int exponent = 0;
    double scale = 1.0;
    while (exponent < 6 && diff > scale) {
        scale *= 4294967296.0;
        ++exponent;
    }
    double quotient = (4294901760.0 * scale) / diff;
    uint64_t value = quotient >= 18446744073709551616.0 ? UINT64_MAX : (uint64_t)quotient;
    memset(target, 0, 32);
    if (exponent == 0 && value == 0) {
        memset(target, 0xff, 32);
        return;
    }
    target[6 - exponent] = (uint32_t)value;
    target[7 - exponent] = (uint32_t)(value >> 32);
}

bool stratum_submit(struct pool_infos *pool, struct work *work)
{
    const struct stratum_protocol_ops *ops = stratum_get_protocol_ops(&pool->stratum);
    return ops->submit_share(pool, work);
}
