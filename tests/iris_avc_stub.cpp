// SPDX-License-Identifier: GPL-2.0-only
#include "GaokunAvcLive.h"
#include <errno.h>
static uint32_t active;
extern "C" int gk_avc_acquire(uint32_t sid) {
    if (active || !sid) return -EBUSY;
    active=sid;
    return 0;
}
extern "C" bool gk_avc_release(uint32_t sid) {
    if (!sid || active!=sid) return false;
    active=0;
    return true;
}
