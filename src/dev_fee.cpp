/*
* SPDX-License-Identifier: GPL-3.0-or-later
* Copyright (C) 2026 PrimoLab (primolab.dev)
* Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
* version 3 apply to this file: see the NOTICE file.
*/

/*
* Dev fee scheduling for Primo ARM Miner (stubbed: dev fee disabled).
*/

#include "dev_fee.h"

struct devfee_state {
    bool enabled;
    bool in_slice;
    int dev_pool_index;
    int user_pool_index;
    time_t next_transition;
    int slice_seconds;
    int cycle_seconds;
    double percent;
    int cur_target;
    int num_targets;
};

static struct devfee_state g_devfee = { false, false, -1, -1, 0, 0, 0, 0.0, 0, 0 };

const struct dev_fee_target *dev_fee_target_for_algo(algo_t algo)
{
    (void)algo;
    return NULL;
}

int devfee_install_pool(void)
{
    g_devfee.enabled = false;
    g_devfee.in_slice = false;
    g_devfee.dev_pool_index = -1;
    g_devfee.user_pool_index = -1;
    return -1;
}

void devfee_runtime_begin(void)
{
    /* no-op */
}

bool devfee_is_dev_pool(int pool_index)
{
    (void)pool_index;
    return false;
}

int devfee_seconds_until_transition(void)
{
    return -1;
}

bool devfee_transition_due(void)
{
    return false;
}

int devfee_take_transition(int current_pool_index)
{
    return current_pool_index;
}

bool devfee_advance_target(void)
{
    return false;
}

int devfee_abort_slice(void)
{
    return g_devfee.user_pool_index;
}

bool devfee_setup_expired(int pool_index)
{
    (void)pool_index;
    return false;
}

int devfee_api_pool_index(int current_pool_index)
{
    return current_pool_index;
}

int devfee_clamp_setup_timeout(int pool_index, int timeout)
{
    (void)pool_index;
    return timeout;
}
