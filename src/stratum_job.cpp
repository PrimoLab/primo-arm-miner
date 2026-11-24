/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "stratum_internal.h"

bool stratum_update_time_offset(struct stratum_ctx *sctx, const char *stime, bool swap32)
{
    uint8_t bytes[4];
    if (!stime || strlen(stime) != 8 || !hex2bin(bytes, stime, 4))
        return false;
    uint32_t timestamp = 0;
    for (int i = 0; i < 4; ++i)
        timestamp |= (uint32_t)bytes[i] << (8 * (swap32 ? 3 - i : i));
    int64_t offset = (int64_t)timestamp - (int64_t)time(NULL);
    if (offset > INT32_MAX)
        offset = INT32_MAX;
    if (offset < INT32_MIN)
        offset = INT32_MIN;
    if (offset > sctx->srvtime_diff) {
        sctx->srvtime_diff = (int32_t)offset;
        if (opt_protocol && offset > 20)
            applog(LOG_INFO, "Pool clock leads local time by %d seconds", sctx->srvtime_diff);
    }
    return true;
}

void stratum_free_merkle(unsigned char **merkle, int merkle_count)
{
    if (!merkle)
        return;

    for (int i = 0; i < merkle_count; i++)
        free(merkle[i]);
    free(merkle);
}

void stratum_job_clear_merkle(struct stratum_job *job)
{
    stratum_free_merkle(job->merkle, job->merkle_count);
    job->merkle = NULL;
    job->merkle_count = 0;
}

void stratum_capture_next_diff_locked(struct stratum_ctx *sctx)
{
    sctx->job.diff = sctx->next_diff;
    memcpy(sctx->job.target, sctx->next_target, sizeof(sctx->job.target));
    sctx->job.target_set = sctx->next_target_set;
}

bool stratum_decode_merkle_array(json_t *merkle_arr, unsigned char ***merkle_out, int *merkle_count_out)
{
    if (!json_is_array(merkle_arr)) {
        applog(LOG_ERR, "Merkle branches must form an array");
        return false;
    }
    int count = (int)json_array_size(merkle_arr);
    unsigned char **branches = NULL;
    if (count) {
        branches = (unsigned char **)calloc((size_t)count, sizeof(*branches));
        if (!branches) {
            applog(LOG_ERR, "Cannot allocate the merkle branch array");
            return false;
        }
    }
    for (int i = 0; i < count; ++i) {
        const char *text = json_string_value(json_array_get(merkle_arr, (size_t)i));
        if (!text || strlen(text) != 64) {
            applog(LOG_ERR, "Merkle branch must be a string of 64 hexadecimal characters");
            stratum_free_merkle(branches, count);
            return false;
        }
        branches[i] = (unsigned char *)malloc(32);
        if (!branches[i]) {
            applog(LOG_ERR, "Cannot allocate merkle branch bytes");
            stratum_free_merkle(branches, count);
            return false;
        }
        if (!hex2bin(branches[i], text, 32)) {
            stratum_free_merkle(branches, count);
            return false;
        }
    }
    *merkle_out = branches;
    *merkle_count_out = count;
    return true;
}

static void stratum_free_job_locked(struct stratum_ctx *sctx)
{
    free(sctx->job.job_id);
    stratum_job_clear_merkle(&sctx->job);
    sctx->job.xnonce2 = NULL;
    free(sctx->job.coinbase);
    memset(&sctx->job, 0, sizeof(struct stratum_job));
}

void stratum_free_job(struct stratum_ctx *sctx)
{
    pthread_mutex_lock(&stratum_work_lock);
    stratum_free_job_locked(sctx);
    pthread_mutex_unlock(&stratum_work_lock);
}

bool stratum_commit_job_update(struct stratum_ctx *sctx, stratum_job_apply_fn apply_job_locked,
    stratum_work_build_fn build_work_locked, void *opaque, bool clean)
{
    struct work new_work;

    if (!miner_work_init(&new_work))
        return false;

    pthread_mutex_lock(&stratum_work_lock);
    if (!apply_job_locked(sctx, opaque)) {
        pthread_mutex_unlock(&stratum_work_lock);
        miner_work_cleanup(&new_work);
        return false;
    }

    build_work_locked(sctx, &new_work);
    pthread_mutex_unlock(&stratum_work_lock);

    stratum_publish_work(&new_work, clean);
    miner_work_cleanup(&new_work);
    return true;
}
