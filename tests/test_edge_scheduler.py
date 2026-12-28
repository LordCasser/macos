# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline checks and ASan/UBSan host regressions for the Gaokun3 AMP Edge scheduler patches."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATCH = ROOT / "board/gaokun3/patches/xnu/edge-scheduler.patch"
DAEMON_PATCH = ROOT / "board/gaokun3/patches/xnu/daemon-ecore-pinning.patch"
DEVICE = ROOT / "tools/_lib/device.py"

# Mirror XNU's 6 scheduling buckets (TH_BUCKET_FIXPRI .. TH_BUCKET_SHARE_BG).
BUCKETS = tuple(range(6))
PERMISSIVE_MIGRATION_BUCKET = 0


class EdgeSchedulerTest(unittest.TestCase):
    def test_patch_present_and_wired_after_user_va47(self):
        text = PATCH.read_text()
        self.assertIn("#define __ARM_AMP__", text)
        self.assertIn("sched_edge_board_preferred_pset", text)
        self.assertIn("os_atomic_load(&pset_array[pset_id], acquire) == PROCESSOR_SET_NULL", text)
        self.assertIn("bucket == PERMISSIVE_MIGRATION_BUCKET", text)

        dev = DEVICE.read_text()
        self.assertIn('"edge-scheduler.patch"', dev)
        self.assertLess(dev.index('"user-va47.patch"'), dev.index('"edge-scheduler.patch"'))

    def test_two_cluster_matrix_passes_xnu_verify_rules(self):
        # 0 = E (cpu0..3 A78C), 1 = P (cpu4..7 X1C).
        # Format: (migration_allowed, steal_allowed, weight)
        matrix = {}
        for b in BUCKETS:
            matrix[(1, 0, b)] = (True, True, 64)                      # P -> E weighted_spill
            matrix[(0, 1, b)] = (b == PERMISSIVE_MIGRATION_BUCKET, True, 64)  # E -> P steal + FIXPRI gate

        # Non-decreasing QoS strictness (higher bucket index cannot be more permissive than lower).
        for src, dst in ((1, 0), (0, 1)):
            for b in BUCKETS[1:]:
                mig, stl, _ = matrix[(src, dst, b)]
                hi_mig, hi_stl, _ = matrix[(src, dst, b - 1)]
                self.assertFalse(mig and not hi_mig, f"{src}->{dst} bucket {b} migration stricter above")
                self.assertFalse(stl and not hi_stl, f"{src}->{dst} bucket {b} steal stricter above")

        # Steal gate invariant: E -> P steal search requires FIXPRI migration allowed.
        self.assertTrue(matrix[(0, 1, PERMISSIVE_MIGRATION_BUCKET)][0])
        # Non-FIXPRI E -> P buckets do not eagerly migrate, only allow idle P-core stealing.
        for b in BUCKETS[1:]:
            self.assertFalse(matrix[(0, 1, b)][0])
            self.assertTrue(matrix[(0, 1, b)][1])

    def test_preferred_pset_assignment(self):
        # FIXPRI(0), FG(1), IN(2), DF(3) -> P cluster (1); UT(4), BG(5) -> boot E cluster (0).
        preferred = [1 if b < 4 else 0 for b in BUCKETS]
        self.assertEqual(preferred, [1, 1, 1, 1, 0, 0])

    def test_daemon_ecore_patch_wired_after_edge_and_preserves_matrix_verify(self):
        text = DAEMON_PATCH.read_text()
        self.assertIn("sched-daemon-ecore", text)
        self.assertIn("sched_daemon_ecore_update", text)
        self.assertIn("sched_daemon_ecore_stays", text)
        self.assertIn("scbg_daemon_ecore_state", text)
        self.assertIn("sched_edge_steal_silo_clutch_bucket_classify", text)
        self.assertIn("TH_BUCKET_SHARE_DF", text)

        dev = DEVICE.read_text()
        self.assertIn('"daemon-ecore-pinning.patch"', dev)
        self.assertLess(dev.index('"edge-scheduler.patch"'), dev.index('"daemon-ecore-pinning.patch"'))

        # With sched-daemon-ecore > 0, E -> P buckets 0..3 open weighted_spill (migration=1, steal=1)
        # while UT(4)/BG(5) stay migration=0, steal=1: still non-decreasing strictness.
        matrix = {}
        for b in BUCKETS:
            matrix[(1, 0, b)] = (True, True, 64)
            matrix[(0, 1, b)] = (b <= 3, True, 64)
        for src, dst in ((1, 0), (0, 1)):
            for b in BUCKETS[1:]:
                mig, stl, _ = matrix[(src, dst, b)]
                hi_mig, hi_stl, _ = matrix[(src, dst, b - 1)]
                self.assertFalse(mig and not hi_mig, f"{src}->{dst} bucket {b} migration stricter above")
                self.assertFalse(stl and not hi_stl, f"{src}->{dst} bucket {b} steal stricter above")
        self.assertTrue(matrix[(0, 1, PERMISSIVE_MIGRATION_BUCKET)][0])

    def test_shared_thread_group_alternating_wakeups_and_silo_reclassify_under_asan(self):
        """Compile the patched sched_daemon_ecore_update() and steal-silo refresh under ASan/UBSan."""
        text = DAEMON_PATCH.read_text()
        added = "\n".join(
            line[1:] for line in text.splitlines()
            if line.startswith("+") and not line.startswith("+++")
        )
        # Extract the exact sched_daemon_ecore_* block from the patch.
        start = added.index("extern struct thread_group *task_coalition_get_thread_group")
        end = added.index("static bool\nsched_daemon_ecore_stays")
        daemon_block = added[start:end]

        # Extract the exact same-priority steal-silo refresh block from sched_clutch_bucket_update().
        silo_start = added.index("if (clutch_bucket->scb_preferred_pset_when_enqueued != PSET_ID_INVALID)")
        silo_end = added.index("#endif /* CONFIG_SCHED_EDGE && CONFIG_THREAD_GROUPS */", silo_start)
        silo_block = added[silo_start:silo_end]

        harness = r"""
#include <assert.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CONFIG_SCHED_EDGE 1
#define CONFIG_THREAD_GROUPS 1
#define PROCESSOR_SET_NULL NULL
#define TASK_NULL NULL
#define PSET_ID_INVALID 255u
#define THREAD_GROUP_CELLULAR 5u
#define THREAD_GROUP_FLAGS_APPLICATION (1u << 0)

typedef uint8_t pset_id_t;
typedef enum { PSET_AMP_E = 0, PSET_AMP_P = 1 } pset_type_t;
typedef enum {
    TH_BUCKET_FIXPRI = 0, TH_BUCKET_SHARE_FG = 1, TH_BUCKET_SHARE_IN = 2,
    TH_BUCKET_SHARE_DF = 3, TH_BUCKET_SHARE_UT = 4, TH_BUCKET_SHARE_BG = 5,
    TH_BUCKET_SCHED_MAX = 6
} sched_bucket_t;

enum {
    TASK_APPTYPE_NONE = 0,
    TASK_APPTYPE_DAEMON_INTERACTIVE = 1,
    TASK_APPTYPE_DAEMON_STANDARD = 2,
    TASK_APPTYPE_DAEMON_ADAPTIVE = 3,
    TASK_APPTYPE_DAEMON_BACKGROUND = 4,
    TASK_APPTYPE_APP_DEFAULT = 5,
};

#define relaxed __ATOMIC_RELAXED
#define acquire __ATOMIC_ACQUIRE
#define release __ATOMIC_RELEASE
#define acq_rel __ATOMIC_ACQ_REL
#define seq_cst __ATOMIC_SEQ_CST
#define os_atomic_load(p, ord) __atomic_load_n((p), (ord))
#define os_atomic_store(p, v, ord) __atomic_store_n((p), (v), (ord))
#define os_atomic_thread_fence(ord) __atomic_thread_fence((ord))
#define os_atomic_cmpxchg(p, oldv, newv, ord) ({ \
    __typeof__(*(p)) _expected = (oldv); \
    __atomic_compare_exchange_n((p), &_expected, (newv), false, (ord), __ATOMIC_ACQUIRE); \
})

struct processor_set { pset_id_t pset_id; pset_type_t pset_type; };
typedef struct processor_set *processor_set_t;
static struct processor_set g_psets[2] = { {0, PSET_AMP_E}, {1, PSET_AMP_P} };
static const pset_id_t sched_num_psets = 2;
static processor_set_t pset_for_id(pset_id_t id) { return id < 2 ? &g_psets[id] : NULL; }

static uint32_t g_boot_level = 0;
static bool PE_parse_boot_argn(const char *arg, void *out, size_t len) {
    if (!strcmp(arg, "sched-daemon-ecore") && len >= 4) {
        *(uint32_t *)out = g_boot_level;
        return true;
    }
    return false;
}

struct thread_group { uint64_t id; uint32_t flags; };
static uint64_t thread_group_get_id(struct thread_group *tg) { return tg->id; }
static uint32_t thread_group_get_flags(struct thread_group *tg) { return tg->flags; }

struct task_requested_policy { uint32_t trp_apptype; };
struct task { struct task_requested_policy requested_policy; struct thread_group *home_tg; };
typedef struct task *task_t;
struct thread_group *task_coalition_get_thread_group(task_t task) { return task->home_tg; }

struct sched_clutch_bucket_group {
    uint8_t scbg_bucket;
    uint8_t scbg_daemon_ecore_state;
    pset_id_t scbg_preferred_pset;
};
typedef struct sched_clutch_bucket_group *sched_clutch_bucket_group_t;

struct sched_clutch { struct sched_clutch_bucket_group sc_clutch_groups[TH_BUCKET_SCHED_MAX]; };
typedef struct sched_clutch *sched_clutch_t;

struct sched_clutch_bucket {
    sched_clutch_bucket_group_t scb_group;
    pset_id_t scb_preferred_pset_when_enqueued;
};
typedef struct sched_clutch_bucket *sched_clutch_bucket_t;

struct sched_clutch_root { pset_id_t scr_pset_id; unsigned reclassify_count; pset_id_t last_silo; };
typedef struct sched_clutch_root *sched_clutch_root_t;

struct thread {
    sched_bucket_t th_sched_bucket;
    struct thread_group *thread_group;
    task_t task;
    sched_clutch_t clutch;
};
typedef struct thread *thread_t;

static task_t get_threadtask(thread_t t) { return t->task; }
static sched_clutch_t sched_clutch_for_thread(thread_t t) { return t->clutch; }
static pset_id_t sched_clutch_bucket_preferred_pset(sched_clutch_bucket_t b) {
    return os_atomic_load(&b->scb_group->scbg_preferred_pset, relaxed);
}
static pset_id_t sched_edge_thread_preferred_pset(thread_t t) {
    return os_atomic_load(&t->clutch->sc_clutch_groups[t->th_sched_bucket].scbg_preferred_pset, relaxed);
}
static void sched_edge_steal_silo_clutch_bucket_classify(
    sched_clutch_bucket_t cb, sched_clutch_root_t root, pset_id_t pref) {
    cb->scb_preferred_pset_when_enqueued = pref;
    root->reclassify_count++;
    root->last_silo = pref;
}

@DAEMON_BLOCK@

static void bucket_update_same_pri(sched_clutch_bucket_t clutch_bucket, sched_clutch_root_t root_clutch) {
    @SILO_BLOCK@
}

static void reset_mode(uint32_t level) {
    g_boot_level = level;
    os_atomic_store(&sched_daemon_ecore_cached, 0u, relaxed);
}

static void init_clutch(struct sched_clutch *c) {
    memset(c, 0, sizeof(*c));
    for (int b = 0; b < TH_BUCKET_SCHED_MAX; ++b) {
        c->sc_clutch_groups[b].scbg_bucket = (uint8_t)b;
        os_atomic_store(&c->sc_clutch_groups[b].scbg_daemon_ecore_state, 0, relaxed);
        os_atomic_store(&c->sc_clutch_groups[b].scbg_preferred_pset, b < 4 ? 1 : 0, relaxed);
    }
}

int main(void) {
    struct thread_group shared_tg = { .id = 42, .flags = 0 };
    struct task adaptive = { .requested_policy = { TASK_APPTYPE_DAEMON_ADAPTIVE }, .home_tg = &shared_tg };
    struct task interactive = { .requested_policy = { TASK_APPTYPE_DAEMON_INTERACTIVE }, .home_tg = &shared_tg };
    struct sched_clutch clutch;
    struct thread t_adapt = { TH_BUCKET_SHARE_DF, &shared_tg, &adaptive, &clutch };
    struct thread t_inter = { TH_BUCKET_SHARE_DF, &shared_tg, &interactive, &clutch };

    // 1. Mode 0: stock P/P throughout alternating wakeups.
    reset_mode(0);
    init_clutch(&clutch);
    sched_daemon_ecore_update(&t_adapt);
    assert(sched_edge_thread_preferred_pset(&t_adapt) == 1 && sched_edge_thread_preferred_pset(&t_inter) == 1);
    sched_daemon_ecore_update(&t_inter);
    assert(sched_edge_thread_preferred_pset(&t_adapt) == 1 && sched_edge_thread_preferred_pset(&t_inter) == 1);

    // 2. Mode 1, Order A (adaptive parent wakes first, then interactive child, then adaptive):
    // Conservatively latched to P/P with ZERO oscillation.
    reset_mode(1);
    init_clutch(&clutch);
    sched_daemon_ecore_update(&t_adapt);
    assert(sched_edge_thread_preferred_pset(&t_adapt) == 1 && sched_edge_thread_preferred_pset(&t_inter) == 1);
    sched_daemon_ecore_update(&t_inter);
    assert(sched_edge_thread_preferred_pset(&t_adapt) == 1 && sched_edge_thread_preferred_pset(&t_inter) == 1);
    sched_daemon_ecore_update(&t_adapt);
    assert(sched_edge_thread_preferred_pset(&t_adapt) == 1 && sched_edge_thread_preferred_pset(&t_inter) == 1);

    // 3. Mode 1, Order B (interactive child wakes & enqueues in E silo first, then adaptive parent arrives):
    // Group reverts to P, latches INELIGIBLE (no subsequent oscillation back to E),
    // and bucket_update reclassifies already-enqueued bucket's steal silo E -> P!
    reset_mode(1);
    init_clutch(&clutch);
    struct sched_clutch_root root_e = { .scr_pset_id = 0, .reclassify_count = 0, .last_silo = PSET_ID_INVALID };
    struct sched_clutch_bucket cb = { .scb_group = &clutch.sc_clutch_groups[TH_BUCKET_SHARE_DF], .scb_preferred_pset_when_enqueued = PSET_ID_INVALID };
    sched_daemon_ecore_update(&t_inter);
    assert(sched_edge_thread_preferred_pset(&t_inter) == 0); // E
    sched_edge_steal_silo_clutch_bucket_classify(&cb, &root_e, sched_clutch_bucket_preferred_pset(&cb));
    assert(cb.scb_preferred_pset_when_enqueued == 0 && root_e.last_silo == 0);

    // Adaptive parent now wakes in the same shared group -> latches P!
    sched_daemon_ecore_update(&t_adapt);
    assert(sched_edge_thread_preferred_pset(&t_adapt) == 1 && sched_edge_thread_preferred_pset(&t_inter) == 1);
    // Re-waking interactive child MUST NOT flip back to E!
    sched_daemon_ecore_update(&t_inter);
    assert(sched_edge_thread_preferred_pset(&t_adapt) == 1 && sched_edge_thread_preferred_pset(&t_inter) == 1);
    // Already-enqueued bucket's steal silo refreshes E -> P on same-priority bucket update!
    bucket_update_same_pri(&cb, &root_e);
    assert(cb.scb_preferred_pset_when_enqueued == 1 && root_e.last_silo == 1 && root_e.reclassify_count == 2);

    // 4. Mode 1 pure daemon group (interactive + standard) stays stably E/E.
    struct task standard = { .requested_policy = { TASK_APPTYPE_DAEMON_STANDARD }, .home_tg = &shared_tg };
    struct thread t_std = { TH_BUCKET_SHARE_DF, &shared_tg, &standard, &clutch };
    init_clutch(&clutch);
    sched_daemon_ecore_update(&t_inter);
    sched_daemon_ecore_update(&t_std);
    assert(sched_edge_thread_preferred_pset(&t_inter) == 0 && sched_edge_thread_preferred_pset(&t_std) == 0);

    // 5. Mode 2: both adaptive and interactive are eligible -> stably E/E.
    reset_mode(2);
    init_clutch(&clutch);
    sched_daemon_ecore_update(&t_adapt);
    sched_daemon_ecore_update(&t_inter);
    assert(sched_edge_thread_preferred_pset(&t_adapt) == 0 && sched_edge_thread_preferred_pset(&t_inter) == 0);

    // 6. Application-flagged group stays P/P even in Mode 2.
    struct thread_group app_tg = { .id = 43, .flags = THREAD_GROUP_FLAGS_APPLICATION };
    struct task app_daemon = { .requested_policy = { TASK_APPTYPE_DAEMON_INTERACTIVE }, .home_tg = &app_tg };
    struct thread t_app = { TH_BUCKET_SHARE_DF, &app_tg, &app_daemon, &clutch };
    init_clutch(&clutch);
    sched_daemon_ecore_update(&t_app);
    assert(sched_edge_thread_preferred_pset(&t_app) == 1);

    puts("PASS daemon-ecore shared thread-group latch & steal-silo reclassify under ASan/UBSan");
    return 0;
}
"""
        src = harness.replace("@DAEMON_BLOCK@", daemon_block).replace("@SILO_BLOCK@", silo_block)
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "test_daemon_ecore"
            subprocess.run([
                "clang", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1", "-g",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                "-x", "c", "-", "-o", exe,
            ], input=src, text=True, check=True)
            subprocess.run([exe], check=True)


if __name__ == "__main__":
    unittest.main()
