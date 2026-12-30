#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline security and XNU patch tests for post-policy scoped read-only bindfs Launch Constraints."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATCH = ROOT / "board/gaokun3/patches/xnu/scoped-bindfs-launch-constraint.patch"
DEVICE = ROOT / "tools/_lib/device.py"
XNU_FEED_ROOT_CANDIDATES = (
    ROOT / ".build/gaokun3/feeds/xnu-3199e8bc",
    ROOT.parents[1] / "gaokun3-macos/.build/gaokun3/feeds/xnu-3199e8bc",
)
XNU_PATCHLIST_CANDIDATES = (
    ROOT / ".build/gaokun3/gaokun3/macos-27.3-26C62/gaokun3_macos/xnu-patches.list",
    ROOT.parents[1] / "gaokun3-macos/.build/gaokun3/gaokun3/macos-27.3-26C62/gaokun3_macos/xnu-patches.list",
)


def _extract_added_c_from_patch() -> tuple[str, str, str]:
    """Extract the exact C code added to kern_exec.c and mac_process.c."""
    lines = PATCH.read_text().splitlines()
    kern_blocks: list[str] = []
    mac_loop_blocks: list[str] = []
    mac_tail_blocks: list[str] = []
    in_mac = False
    mac_hunk = 0
    collecting_kern = False
    for line in lines:
        if line.startswith("--- a/security/mac_process.c"):
            in_mac = True
            collecting_kern = False
            continue
        if in_mac:
            if line.startswith("@@ "):
                mac_hunk += 1
                continue
            if line.startswith("+") and not line.startswith("+++"):
                if mac_hunk == 2:
                    mac_loop_blocks.append(line[1:])
                elif mac_hunk == 3:
                    mac_tail_blocks.append(line[1:])
            continue
        if line.startswith("+static volatile int gaokun_bindfs_lc_sealed"):
            collecting_kern = True
        if collecting_kern:
            if line.startswith("+"):
                kern_blocks.append(line[1:])
            elif line.startswith(" static int") or line.startswith("@@"):
                collecting_kern = False
    kern_code = "\n".join(kern_blocks) + "\n"
    mac_loop = "\n".join(mac_loop_blocks) + "\n"
    mac_tail = "\n".join(mac_tail_blocks) + "\n"
    assert "gaokun_bindfs_lc_register" in kern_code
    assert "gaokun_bindfs_lc_seal" in kern_code
    assert "gaokun_bindfs_launch_constraint_match" in kern_code
    assert "gaokun_bindfs_launch_constraint_exempt_amfi" in kern_code
    assert "gaokun_bindfs_launch_constraint_observe" in kern_code
    assert "gaokun_bindfs_lc_sysctl" in kern_code
    assert "gaokun_bindfs_launch_constraint_exempt_amfi(" in mac_loop
    assert "kfree_data(step_desc, step_desc_len);" in mac_loop
    assert "continue;" in mac_loop
    assert "return 0" not in mac_loop
    assert "gaokun_bindfs_launch_constraint_observe(curp, imgp, error, gaokun_bindfs_amfi_exempted);" in mac_tail
    assert "return 0" not in mac_tail
    return kern_code, mac_loop, mac_tail


class TestScopedBindfsLaunchConstraint(unittest.TestCase):
    def test_patch_wired_and_daily_args_untouched(self):
        self.assertTrue(PATCH.is_file())
        daily = (ROOT / "board/gaokun3/configs/rework-daily.args").read_text().strip()
        self.assertNotIn("no-lc", daily)
        self.assertNotIn("gk-di", daily)

        dev_text = DEVICE.read_text()
        self.assertIn('"scoped-bindfs-launch-constraint.patch"', dev_text)

        env = dict(os.environ)
        if not (ROOT / ".build/26C62/layout.json").is_file() and not env.get("GK3_APFS_LAYOUT"):
            env.setdefault("GK3_OS", "26C5035r")
        subprocess.run(
            [
                sys.executable, "-B", "-c",
                f"import sys; sys.path.insert(0, {str(ROOT / 'tools/_lib')!r}); "
                "import device\n"
                "for assertions in (False, True):\n"
                "    patches = device.xnu_base_patches(assertions=assertions)\n"
                "    assert 'scoped-bindfs-launch-constraint.patch' in patches\n",
            ],
            env=env,
            check=True,
        )

    def test_patch_applies_zero_fuzz_and_preserves_downstream_patches(self):
        patch_text = PATCH.read_text()
        self.assertIn("--- a/bsd/kern/kern_exec.c", patch_text)
        self.assertIn("--- a/security/mac_process.c", patch_text)
        self.assertIn("+\tgaokun_bindfs_lc_seal();", patch_text)
        self.assertIn("gaokun_bindfs_launch_constraint_exempt_amfi(", patch_text)
        self.assertIn("gaokun_bindfs_launch_constraint_observe(curp, imgp, error, gaokun_bindfs_amfi_exempted);", patch_text)
        # Never short-circuit MAC_POLICY_ITERATE with an early `return 0;` in mac_process.c.
        mac_part = patch_text.split("--- a/security/mac_process.c", 1)[1]
        self.assertNotIn("return 0", mac_part)
        self.assertNotIn("no-lc=1", patch_text)
        self.assertNotIn("MenuBarAgent", patch_text)

        feed_root = next((p for p in XNU_FEED_ROOT_CANDIDATES if (p / "bsd/kern/kern_exec.c").is_file()), None)
        plist_path = next((p for p in XNU_PATCHLIST_CANDIDATES if p.is_file()), None)
        if feed_root is None or plist_path is None:
            self.skipTest("26C62 XNU feed not staged locally")

        targets = ("bsd/kern/kern_exec.c", "security/mac_process.c")

        def extract_target_diffs(p: Path) -> str:
            txt = p.read_text(errors="replace")
            if not any(rel in txt for rel in targets):
                return ""
            out, keep = [], False
            for line in txt.splitlines(True):
                if line.startswith("diff --git "):
                    keep = any(rel in line for rel in targets)
                elif line.startswith("--- a/"):
                    keep = any(line.startswith(f"--- a/{rel}") for rel in targets)
                if keep:
                    out.append(line)
            return "".join(out)

        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            for rel in targets:
                dst = t / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((feed_root / rel).read_bytes())

            pre, post = [], []
            seen_scanout = False
            for pstr in plist_path.read_text().splitlines():
                p = Path(pstr)
                if p.name == PATCH.name:
                    continue
                if p.name == "scanout.patch":
                    seen_scanout = True
                (post if seen_scanout else pre).append(p)

            for p in pre:
                sub = extract_target_diffs(p)
                if sub:
                    subprocess.run(
                        ["patch", "-p1", "--batch", "--no-backup-if-mismatch"],
                        input=sub, text=True, cwd=t, check=True, capture_output=True,
                    )

            # Zero-fuzz apply of scoped-bindfs-launch-constraint.patch across both files.
            subprocess.run(["git", "apply", "--check", str(PATCH)], cwd=t, check=True, capture_output=True, text=True)
            subprocess.run(
                ["patch", "-p1", "--fuzz=0", "--batch", "--no-backup-if-mismatch"],
                input=patch_text, text=True, cwd=t, check=True, capture_output=True,
            )

            # Verify hook ordering in patched security/mac_process.c:
            # MAC_POLICY_ITERATE runs hook(...) BEFORE exempt_amfi(...), exempt_amfi frees step_desc
            # and continues the loop, and observe(...) runs strictly after policy_fail before `return error;`.
            patched_mac = (t / "security/mac_process.c").read_text()
            idx_iter = patched_mac.index("MAC_POLICY_ITERATE({")
            idx_hook = patched_mac.index("int step_err = hook(", idx_iter)
            idx_exempt = patched_mac.index("gaokun_bindfs_launch_constraint_exempt_amfi(", idx_hook)
            idx_fail = patched_mac.index("policy_fail:", idx_exempt)
            idx_obs = patched_mac.index("gaokun_bindfs_launch_constraint_observe(curp, imgp, error, gaokun_bindfs_amfi_exempted);", idx_fail)
            idx_ret = patched_mac.index("return error;", idx_obs)
            self.assertLess(idx_iter, idx_hook)
            self.assertLess(idx_hook, idx_exempt)
            self.assertLess(idx_exempt, idx_fail)
            self.assertLess(idx_fail, idx_obs)
            self.assertLess(idx_obs, idx_ret)

            # Every subsequent board patch touching kern_exec.c or mac_process.c must still apply cleanly.
            for p in post:
                sub = extract_target_diffs(p)
                if sub:
                    subprocess.run(
                        ["patch", "-p1", "--batch", "--no-backup-if-mismatch"],
                        input=sub, text=True, cwd=t, check=True, capture_output=True,
                    )

    def test_bindfs_lc_c_logic_under_asan_ubsan_and_tsan(self):
        """Compile the exact C code from scoped-bindfs-launch-constraint.patch under
        ASan+UBSan and TSan and exhaustively verify registration, sealing, matching,
        post-policy narrow AMFI-only c[8]p[1]m[1]e[6] exemption, non-AMFI policy veto
        authority, zero step_desc leaks, and multi-threaded safety."""
        kern_c, mac_loop_c, mac_tail_c = _extract_added_c_from_patch()
        harness = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define XNU_OWNER_DATA_MOUNT 1
#define XNU_TARGET_OS_OSX 1
#define MNT_RDONLY 0x00000001u
#define CTLTYPE_STRING 3
#define CTLFLAG_RD 0x80000000
#define CTLFLAG_LOCKED 0x00400000
#define OID_AUTO (-1)
#define NULLVP ((vnode_t)NULL)
#define OS_REASON_NULL NULL
#define IMGPF_SPAWN 0x00000010u
#define IMGPF_EXEC 0x00000100u
#define CS_VALID 0x00000001u
#define CS_SIGNED 0x20000000u
#define CS_LAUNCH_TYPE_NONE 0
#define CS_LAUNCH_TYPE_SYSTEM_SERVICE 1
#define CS_VALIDATION_CATEGORY_INVALID 0u
#define CS_VALIDATION_CATEGORY_PLATFORM 1u

typedef int pid_t;
typedef void *os_reason_t;
typedef struct vfs_context *vfs_context_t;
typedef struct statfs_mock { char f_fstypename[16]; } statfs_mock_t;
typedef struct mount { statfs_mock_t sfs; uint32_t flags; } *mount_t;
enum vtype { VNON, VREG, VDIR, VLNK };
typedef struct vnode {
    mount_t mnt;
    enum vtype type;
    uint64_t fileid;
} *vnode_t;

struct cs_blob {
    int platform_binary;
    unsigned int validation_category;
    const char *identity;
};

struct proc {
    pid_t pid;
    pid_t orig_ppid;
    uint32_t csflags;
    struct cs_blob *blob;
};
typedef struct proc *proc_t;

struct _posix_spawnattr {
    uint8_t psa_launch_type;
};

struct image_params {
    vnode_t ip_vp;
    uint32_t ip_flags;
    int ip_mac_return;
    void *ip_cs_error;
    void *ip_px_sa;
};

struct vnode_attr {
    uint32_t wanted;
    uint32_t supported;
    uint64_t va_fileid;
};
#define VATTR_INIT(v) memset((v), 0, sizeof(*(v)))
#define VATTR_BIT_va_fileid 1u
#define VATTR_WANTED(v, f) ((v)->wanted |= VATTR_BIT_##f)
#define VATTR_IS_SUPPORTED(v, f) (((v)->supported & VATTR_BIT_##f) != 0)

struct sysctl_oid;
struct sysctl_req {
    void *newptr;
    char out[160];
    size_t out_len;
};
#define SYSCTL_HANDLER_ARGS (struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req)
#define SYSCTL_PROC(parent, nbr, name, kind, a1, a2, fn, fmt, desc) static int (*const _reg_##name) SYSCTL_HANDLER_ARGS = (fn);
static int SYSCTL_OUT(struct sysctl_req *req, const void *p, size_t n) {
    assert(n <= sizeof(req->out));
    memcpy(req->out, p, n);
    req->out_len = n;
    return 0;
}

static _Thread_local proc_t g_current_proc = NULL;
static int g_getattr_err = 0;
static bool g_getattr_unsupported = false;
static int g_live_descs = 0;

static char *kalloc_desc(const char *s, size_t *out_len) {
    size_t len = strlen(s) + 1;
    char *p = (char *)malloc(len);
    assert(p != NULL);
    memcpy(p, s, len);
    *out_len = len;
    __atomic_fetch_add(&g_live_descs, 1, __ATOMIC_RELAXED);
    return p;
}

static void kfree_data(void *p, size_t len) {
    assert(p != NULL && len > 0);
    __atomic_fetch_sub(&g_live_descs, 1, __ATOMIC_RELAXED);
    free(p);
}

static vfs_context_t vfs_context_current(void) { return (vfs_context_t)1; }
static mount_t vnode_mount(vnode_t vp) { return vp->mnt; }
static enum vtype vnode_vtype(vnode_t vp) { return vp->type; }
static uint32_t vfs_flags(mount_t m) { return m->flags; }
static statfs_mock_t *vfs_statfs(mount_t m) { return &m->sfs; }
static proc_t current_proc(void) { return g_current_proc; }
static pid_t proc_getpid(proc_t p) { return p->pid; }
static pid_t proc_original_ppid(proc_t p) { return p->orig_ppid; }
static uint32_t proc_getcsflags(proc_t p) { return p->csflags; }
static struct cs_blob *csproc_get_blob(proc_t p) { return p ? p->blob : NULL; }
static int csproc_get_platform_binary(proc_t p) { return (p && p->blob) ? p->blob->platform_binary : 0; }
static unsigned int csblob_get_validation_category(struct cs_blob *b) { return b->validation_category; }
static const char *csblob_get_identity(struct cs_blob *b) { return b->identity; }

static int vnode_getattr(vnode_t vp, struct vnode_attr *va, vfs_context_t ctx) {
    (void)ctx;
    if (g_getattr_err) return g_getattr_err;
    va->va_fileid = vp->fileid;
    va->supported = g_getattr_unsupported ? 0u : va->wanted;
    return 0;
}

/* Exact kernel code under test from scoped-bindfs-launch-constraint.patch (bsd/kern/kern_exec.c) */
""" + kern_c + r"""

/*
 * Composite multi-policy mock of security/mac_process.c:mac_proc_check_launch_constraints()
 * embedding BOTH the exact MAC_POLICY_ITERATE loop body AND tail hook extracted verbatim
 * from scoped-bindfs-launch-constraint.patch.
 */
typedef struct {
    const char *mpc_name;
    int err;
    const char *fatal_desc;
    int calls;
} MockMacPolicy;

static MockMacPolicy g_policies[3];
static size_t g_num_policies = 2;
static bool g_no_lc_bootarg = false;
static char g_mock_reason_sentinel;
static _Thread_local MockMacPolicy *g_active_policy = NULL;

static int mac_error_select(int err1, int err2) {
    if (err1 == 0 && err2 == 0) return 0;
    if (err1 == EPERM || err2 == EPERM) return EPERM;
    return err1 != 0 ? err1 : err2;
}

static int mock_policy_hook(proc_t curp, pid_t orig_ppid, pid_t resp_pid,
    void *spawnattr, size_t spawnattrlen, void *lcd, char **desc_out, size_t *desc_len_out) {
    (void)curp; (void)orig_ppid; (void)resp_pid; (void)spawnattr; (void)spawnattrlen; (void)lcd;
    MockMacPolicy *pol = g_active_policy;
    __atomic_fetch_add(&pol->calls, 1, __ATOMIC_RELAXED);
    if (pol->fatal_desc != NULL) {
        *desc_out = kalloc_desc(pol->fatal_desc, desc_len_out);
    }
    return pol->err;
}

static int mock_mac_proc_check_launch_constraints(proc_t curp, struct image_params *imgp, os_reason_t *reasonp) {
    *reasonp = OS_REASON_NULL;
    if (g_no_lc_bootarg) {
        return 0;
    }
    char *fatal_failure_desc = NULL;
    size_t fatal_failure_desc_len = 0;
    int error = 0;
    bool gaokun_bindfs_amfi_exempted = false;
    pid_t original_parent_id = proc_original_ppid(curp);
    pid_t responsible_pid = 0;
    void *spawnattr = NULL;
    size_t spawnattrlen = 0;
    int lcd = 0;

    for (size_t i = 0; i < g_num_policies; ++i) {
        MockMacPolicy *mpc = &g_policies[i];
        g_active_policy = mpc;
        int (*hook)(proc_t, pid_t, pid_t, void *, size_t, void *, char **, size_t *) = mock_policy_hook;
        /* Exact loop body patched into security/mac_process.c */
""" + mac_loop_c + r"""
            goto policy_fail;
        }
    }

policy_fail:
    if (fatal_failure_desc_len) {
        assert(error != 0);
        *reasonp = &g_mock_reason_sentinel;
    }
    if (fatal_failure_desc_len > 0 && fatal_failure_desc != NULL) {
        kfree_data(fatal_failure_desc, fatal_failure_desc_len);
    }

    /* Exact tail hook patched into security/mac_process.c */
""" + mac_tail_c + r"""
    return error;
}

static void reset_lc(void) {
    gaokun_bindfs_lc_sealed = 0;
    gaokun_bindfs_lc_claimed = 0;
    gaokun_bindfs_lc_active = 0;
    gaokun_bindfs_lc_matched = 0;
    gaokun_bindfs_lc_amfi_exempted = 0;
    gaokun_bindfs_lc_native_allowed = 0;
    gaokun_bindfs_lc_native_denied = 0;
    gaokun_bindfs_lc_last_native_err = 0;
    gaokun_bindfs_lc_mount = NULL;
    gaokun_bindfs_lc_fileid = 0;
    memset(gaokun_bindfs_lc_identity, 0, sizeof(gaokun_bindfs_lc_identity));
    g_current_proc = NULL;
    g_getattr_err = 0;
    g_getattr_unsupported = false;
    g_no_lc_bootarg = false;
    g_num_policies = 2;
    memset(g_policies, 0, sizeof(g_policies));
    g_policies[0].mpc_name = "AMFI";
    g_policies[1].mpc_name = "EndpointSecurity";
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
}

static void check_sysctl(const char *expected) {
    struct sysctl_req req;
    memset(&req, 0, sizeof(req));
    assert(_reg_gaokun_bindfs_lc(NULL, NULL, 0, &req) == 0);
    assert(req.out_len == strlen(expected) + 1);
    assert(strcmp(req.out, expected) == 0);
    req.newptr = (void *)1;
    assert(_reg_gaokun_bindfs_lc(NULL, NULL, 0, &req) == EPERM);
}

typedef struct {
    proc_t caller;
    proc_t child;
    struct image_params *imgp;
    int expected_rc;
    int iterations;
} ThreadCtx;

static void *concurrent_policy_thread(void *arg) {
    ThreadCtx *tc = (ThreadCtx *)arg;
    g_current_proc = tc->caller;
    for (int i = 0; i < tc->iterations; ++i) {
        os_reason_t reason = OS_REASON_NULL;
        int rc = mock_mac_proc_check_launch_constraints(tc->child, tc->imgp, &reason);
        assert(rc == tc->expected_rc);
        if (tc->expected_rc == 0) {
            assert(reason == OS_REASON_NULL);
        } else {
            assert(reason == &g_mock_reason_sentinel);
        }
        struct sysctl_req req;
        memset(&req, 0, sizeof(req));
        assert(_reg_gaokun_bindfs_lc(NULL, NULL, 0, &req) == 0);
    }
    return NULL;
}

int main(void) {
    static const char kExactAmfiVolDesc[] =
        "Launch Constraint Violation, error info: c[8]p[1]m[1]e[6], "
        "(Constraint not matched) launch type 1, failure proc [vc: 1]: "
        "/System/Library/CoreServices/TestService.app/Contents/MacOS/TestService";

    struct mount bind_ro = {{"bindfs"}, MNT_RDONLY};
    struct mount bind_rw = {{"bindfs"}, 0u};
    struct mount apfs_ro = {{"apfs"}, MNT_RDONLY};
    struct proc init_proc = { 1, 0, CS_VALID | CS_SIGNED, NULL };
    struct proc user_proc = { 501, 1, CS_VALID | CS_SIGNED, NULL };
    struct cs_blob xpcproxy_blob = { 1, CS_VALIDATION_CATEGORY_PLATFORM, "com.apple.xpc.proxy" };
    struct proc xpcproxy = { 314, 1, CS_VALID | CS_SIGNED, &xpcproxy_blob };
    struct cs_blob svc_blob = { 1, CS_VALIDATION_CATEGORY_PLATFORM, "com.apple.test.service" };
    struct proc child = { 409, 1, CS_VALID | CS_SIGNED, &svc_blob };
    struct _posix_spawnattr psa = { CS_LAUNCH_TYPE_SYSTEM_SERVICE };
    struct vnode target_vp = { &bind_ro, VREG, 0x51a7f00du };
    struct image_params imgp = { &target_vp, IMGPF_SPAWN, 0, OS_REASON_NULL, &psa };
    os_reason_t reason = OS_REASON_NULL;

    /* 1. Default unregistered boot (active=0): 100% upstream-identical — AMFI c[8]p[1]m[1]e[6] is STILL DENIED! */
    reset_lc();
    check_sysctl("GK3LC sealed=0 active=0 match=0 exempt=0 allow=0 deny=0 err=0");
    gaokun_bindfs_lc_seal();
    check_sysctl("GK3LC sealed=1 active=0 match=0 exempt=0 allow=0 deny=0 err=0");
    g_current_proc = &init_proc;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    assert(gaokun_bindfs_lc_register(&bind_ro, 0x51a7f00du, "com.apple.test.service") == EPERM);

    /* Unregistered + native allow -> 0 */
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == 0);
    assert(reason == OS_REASON_NULL && g_policies[0].calls == 1 && g_policies[1].calls == 1);
    check_sysctl("GK3LC sealed=1 active=0 match=0 exempt=0 allow=0 deny=0 err=0");

    /* Unregistered + exact AMFI c[8]p[1]m[1]e[6] -> MUST STILL BE DENIED (EPERM + reason), 0 leaks */
    g_policies[0].err = EPERM;
    g_policies[0].fatal_desc = kExactAmfiVolDesc;
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EPERM);
    assert(reason == &g_mock_reason_sentinel);
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    check_sysctl("GK3LC sealed=1 active=0 match=0 exempt=0 allow=0 deny=0 err=0");

    /* 2. Registration fail-closed checks (failed registrations MUST NOT claim or activate the slot). */
    reset_lc();
    g_current_proc = NULL;
    assert(gaokun_bindfs_lc_register(&bind_ro, 0x51a7f00du, "com.apple.test.service") == EPERM);
    g_current_proc = &user_proc;
    assert(gaokun_bindfs_lc_register(&bind_ro, 0x51a7f00du, "com.apple.test.service") == EPERM);
    g_current_proc = &init_proc;
    assert(gaokun_bindfs_lc_register(NULL, 0x51a7f00du, "com.apple.test.service") == EINVAL);
    assert(gaokun_bindfs_lc_register(&bind_ro, 0u, "com.apple.test.service") == EINVAL);
    assert(gaokun_bindfs_lc_register(&bind_ro, 0x51a7f00du, NULL) == EINVAL);
    assert(gaokun_bindfs_lc_register(&bind_ro, 0x51a7f00du, "") == EINVAL);
    char long_id[65];
    memset(long_id, 'a', 64);
    long_id[64] = '\0';
    assert(gaokun_bindfs_lc_register(&bind_ro, 0x51a7f00du, long_id) == EINVAL);
    assert(gaokun_bindfs_lc_register(&bind_rw, 0x51a7f00du, "com.apple.test.service") == EPERM);
    assert(gaokun_bindfs_lc_register(&apfs_ro, 0x51a7f00du, "com.apple.test.service") == EPERM);
    check_sysctl("GK3LC sealed=0 active=0 match=0 exempt=0 allow=0 deny=0 err=0");

    /* 3. Valid PID-1 registration succeeds once; unsealed hook MUST NOT exempt or allow. */
    assert(gaokun_bindfs_lc_register(&bind_ro, 0x51a7f00du, "com.apple.test.service") == 0);
    assert(gaokun_bindfs_lc_register(&bind_ro, 0x99999999u, "com.apple.other") == EEXIST);
    g_policies[0].err = EPERM;
    g_policies[0].fatal_desc = kExactAmfiVolDesc;
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EPERM);
    assert(reason == &g_mock_reason_sentinel);
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    check_sysctl("GK3LC sealed=0 active=1 match=0 exempt=0 allow=0 deny=0 err=0");

    /* Seal before /sbin/launchd: post-seal register rejected (EPERM). */
    gaokun_bindfs_lc_seal();
    assert(gaokun_bindfs_lc_register(&bind_ro, 0x99999999u, "com.apple.other") == EPERM);
    check_sysctl("GK3LC sealed=1 active=1 match=0 exempt=0 allow=0 deny=0 err=0");

    /* 4. Composite multi-policy tests on a MATCHED registered bindfs service: */
    /* 4a. AMFI returns exact c[8]p[1]m[1]e[6] (EPERM) AND EndpointSecurity allows (0) ->
     *     BOTH policies execute, AMFI step_desc freed (0 leaks), final verdict 0 (allow). */
    g_policies[0] = (MockMacPolicy){ "AMFI", EPERM, kExactAmfiVolDesc, 0 };
    g_policies[1] = (MockMacPolicy){ "EndpointSecurity", 0, NULL, 0 };
    g_current_proc = &init_proc;
    imgp.ip_flags = IMGPF_SPAWN;
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == 0);
    assert(reason == OS_REASON_NULL);
    assert(g_policies[0].calls == 1 && g_policies[1].calls == 1);
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    check_sysctl("GK3LC sealed=1 active=1 match=1 exempt=1 allow=1 deny=0 err=0");

    /* Same via xpcproxy IMGPF_EXEC trampoline */
    g_current_proc = &xpcproxy;
    imgp.ip_flags = IMGPF_EXEC;
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == 0);
    assert(reason == OS_REASON_NULL);
    assert(g_policies[0].calls == 2 && g_policies[1].calls == 2);
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    check_sysctl("GK3LC sealed=1 active=1 match=2 exempt=2 allow=2 deny=0 err=0");

    /* 4b. AMFI returns exact c[8]p[1]m[1]e[6] (exempted), THEN EndpointSecurity denies fatally (EPERM) ->
     *     BOTH policies ran, EndpointSecurity VETO WINS (EPERM + reason), 0 leaks! */
    g_policies[1].err = EPERM;
    g_policies[1].fatal_desc = "EndpointSecurity denied exec";
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EPERM);
    assert(reason == &g_mock_reason_sentinel);
    assert(g_policies[0].calls == 3 && g_policies[1].calls == 3);
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    check_sysctl("GK3LC sealed=1 active=1 match=3 exempt=3 allow=2 deny=1 err=1");

    /* 4c. AMFI returns exact c[8]p[1]m[1]e[6] (exempted), THEN EndpointSecurity denies NON-fatally (EACCES) ->
     *     BOTH policies ran, EndpointSecurity VETO WINS (EACCES)! */
    g_policies[1].err = EACCES;
    g_policies[1].fatal_desc = NULL;
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EACCES);
    assert(reason == OS_REASON_NULL);
    assert(g_policies[0].calls == 4 && g_policies[1].calls == 4);
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    check_sysctl("GK3LC sealed=1 active=1 match=4 exempt=4 allow=2 deny=2 err=13");

    /* 4d. Earlier non-AMFI policy returns NON-fatal error BEFORE AMFI (3-policy chain) ->
     *     exempting AMFI MUST NOT clear the earlier policy's accumulated error! */
    g_num_policies = 3;
    g_policies[0] = (MockMacPolicy){ "Sandbox", EACCES, NULL, 0 };
    g_policies[1] = (MockMacPolicy){ "AMFI", EPERM, kExactAmfiVolDesc, 0 };
    g_policies[2] = (MockMacPolicy){ "EndpointSecurity", 0, NULL, 0 };
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EACCES);
    assert(reason == OS_REASON_NULL);
    assert(g_policies[0].calls == 1 && g_policies[1].calls == 1 && g_policies[2].calls == 1);
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    check_sysctl("GK3LC sealed=1 active=1 match=5 exempt=5 allow=2 deny=3 err=13");

    /* 4e. Non-AMFI policy ("EndpointSecurity") spoofing the EXACT c[8]p[1]m[1]e[6] string ->
     *     NEVER exempted! Policy name check strictly enforces "AMFI" only! */
    g_num_policies = 2;
    g_policies[0] = (MockMacPolicy){ "EndpointSecurity", EPERM, kExactAmfiVolDesc, 0 };
    g_policies[1] = (MockMacPolicy){ "AMFI", 0, NULL, 0 };
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EPERM);
    assert(reason == &g_mock_reason_sentinel);
    assert(g_policies[0].calls == 1 && g_policies[1].calls == 0);
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    check_sysctl("GK3LC sealed=1 active=1 match=6 exempt=5 allow=2 deny=4 err=1");

    /* 4f. ANY OTHER AMFI violation on the matched service MUST STILL BE DENIED (never exempted!): */
    const char *other_amfi_descs[] = {
        /* Parent constraint failure p[2] */
        "Launch Constraint Violation, error info: c[8]p[2]m[1]e[6], (Constraint not matched) launch type 1, failure proc [vc: 1]: /x",
        /* Responsible process failure p[3] */
        "Launch Constraint Violation, error info: c[8]p[3]m[1]e[6], (Constraint not matched) launch type 1, failure proc [vc: 1]: /x",
        /* Embedded self constraint failure c[2] */
        "Launch Constraint Violation, error info: c[2]p[1]m[1]e[6], (Constraint not matched) launch type 1, failure proc [vc: 1]: /x",
        /* SpawnAttr constraint failure c[5] */
        "Launch Constraint Violation, error info: c[5]p[1]m[1]e[6], (Constraint not matched) launch type 1, failure proc [vc: 1]: /x",
        /* Wrong constraint category e[1] */
        "Launch Constraint Violation, error info: c[8]p[1]m[1]e[1], (Constraint not matched) launch type 1, failure proc [vc: 1]: /x",
        /* Wrong match code m[6] (parent changed) */
        "Launch Constraint Violation, error info: c[8]p[1]m[6]e[6], (Constraint not matched) launch type 1, failure proc [vc: 1]: /x",
        /* Wrong launch type */
        "Launch Constraint Violation, error info: c[8]p[1]m[1]e[6], (Constraint not matched) launch type 2, failure proc [vc: 1]: /x",
        /* Wrong validation category */
        "Launch Constraint Violation, error info: c[8]p[1]m[1]e[6], (Constraint not matched) launch type 1, failure proc [vc: 2]: /x",
        /* Exact prefix with empty trailing path */
        "Launch Constraint Violation, error info: c[8]p[1]m[1]e[6], (Constraint not matched) launch type 1, failure proc [vc: 1]: ",
        /* Truncated prefix */
        "Launch Constraint Violation, error info: c[8]p[1]m[1]e[6]",
    };
    g_current_proc = &init_proc;
    imgp.ip_flags = IMGPF_SPAWN;
    for (size_t k = 0; k < sizeof(other_amfi_descs)/sizeof(other_amfi_descs[0]); ++k) {
        g_policies[0] = (MockMacPolicy){ "AMFI", EPERM, other_amfi_descs[k], 0 };
        g_policies[1] = (MockMacPolicy){ "EndpointSecurity", 0, NULL, 0 };
        assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EPERM);
        assert(reason == &g_mock_reason_sentinel);
        assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    }
    /* AMFI non-EPERM error (e.g. ENOMEM) or NULL desc MUST NOT be exempted */
    g_policies[0] = (MockMacPolicy){ "AMFI", ENOMEM, kExactAmfiVolDesc, 0 };
    g_policies[1] = (MockMacPolicy){ "EndpointSecurity", 0, NULL, 0 };
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == ENOMEM);
    assert(reason == &g_mock_reason_sentinel);
    g_policies[0] = (MockMacPolicy){ "AMFI", EPERM, NULL, 0 };
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EPERM);
    assert(reason == OS_REASON_NULL);
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    /* 12 denials added (10 descs + ENOMEM + NULL desc), ZERO exemptions added (still exempt=5) */
    check_sysctl("GK3LC sealed=1 active=1 match=18 exempt=5 allow=2 deny=16 err=1");

    /* 4g. Unmatched service (wrong identity / remount-RW / wrong fileid) hitting AMFI c[8]p[1]m[1]e[6] -> STILL DENIED! */
    g_policies[0] = (MockMacPolicy){ "AMFI", EPERM, kExactAmfiVolDesc, 0 };
    g_policies[1] = (MockMacPolicy){ "EndpointSecurity", 0, NULL, 0 };
    svc_blob.identity = "com.apple.Safari";
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EPERM);
    assert(reason == &g_mock_reason_sentinel);
    svc_blob.identity = "com.apple.test.service";
    bind_ro.flags = 0u; /* Remounted RW */
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EPERM);
    assert(reason == &g_mock_reason_sentinel);
    bind_ro.flags = MNT_RDONLY;
    target_vp.fileid = 0xdeadbeefu;
    assert(mock_mac_proc_check_launch_constraints(&child, &imgp, &reason) == EPERM);
    assert(reason == &g_mock_reason_sentinel);
    target_vp.fileid = 0x51a7f00du;
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    /* Unmatched denials MUST NOT increment match/exempt/allow/deny! */
    check_sysctl("GK3LC sealed=1 active=1 match=18 exempt=5 allow=2 deny=16 err=1");

    /* 5. Exhaustive negative xpcproxy & direct-launchd predicate checks. */
    g_current_proc = &xpcproxy;
    imgp.ip_flags = IMGPF_SPAWN;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    imgp.ip_flags = IMGPF_EXEC;
    imgp.ip_px_sa = NULL;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    imgp.ip_px_sa = &psa;
    xpcproxy_blob.identity = "com.apple.loginwindow";
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    xpcproxy_blob.identity = NULL;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    xpcproxy_blob.identity = "com.apple.xpc.proxy";
    xpcproxy.csflags = CS_VALID;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    xpcproxy.csflags = CS_SIGNED;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    xpcproxy.csflags = CS_VALID | CS_SIGNED;
    xpcproxy_blob.platform_binary = 0;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    xpcproxy_blob.platform_binary = 1;
    xpcproxy_blob.validation_category = CS_VALIDATION_CATEGORY_INVALID;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    xpcproxy_blob.validation_category = CS_VALIDATION_CATEGORY_PLATFORM;
    xpcproxy.blob = NULL;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    xpcproxy.blob = &xpcproxy_blob;
    xpcproxy.orig_ppid = 501;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    xpcproxy.orig_ppid = 1;

    g_current_proc = &init_proc;
    imgp.ip_flags = IMGPF_SPAWN;
    assert(gaokun_bindfs_launch_constraint_match(NULL, &imgp) == false);
    assert(gaokun_bindfs_launch_constraint_match(&child, NULL) == false);
    imgp.ip_mac_return = EACCES;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    imgp.ip_mac_return = 0;
    imgp.ip_cs_error = (void *)1;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    imgp.ip_cs_error = OS_REASON_NULL;
    imgp.ip_vp = NULLVP;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    imgp.ip_vp = &target_vp;
    target_vp.type = VDIR;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    target_vp.type = VREG;
    target_vp.mnt = &apfs_ro;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    target_vp.mnt = &bind_ro;
    strcpy(bind_ro.sfs.f_fstypename, "apfs");
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    strcpy(bind_ro.sfs.f_fstypename, "bindfs");
    g_getattr_err = EIO;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    g_getattr_err = 0;
    g_getattr_unsupported = true;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    g_getattr_unsupported = false;
    child.orig_ppid = 501;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    child.orig_ppid = 1;
    psa.psa_launch_type = CS_LAUNCH_TYPE_NONE;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    psa.psa_launch_type = CS_LAUNCH_TYPE_SYSTEM_SERVICE;
    child.blob = NULL;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    child.blob = &svc_blob;
    svc_blob.platform_binary = 0;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    svc_blob.platform_binary = 1;
    svc_blob.validation_category = CS_VALIDATION_CATEGORY_INVALID;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    svc_blob.validation_category = CS_VALIDATION_CATEGORY_PLATFORM;
    child.csflags = CS_VALID;
    assert(gaokun_bindfs_launch_constraint_match(&child, &imgp) == false);
    child.csflags = CS_VALID | CS_SIGNED;

    /* Bounded step_desc_len check: truncated len shorter than prefix MUST fail without OOB read. */
    assert(gaokun_bindfs_launch_constraint_exempt_amfi(&child, &imgp, "AMFI", EPERM, kExactAmfiVolDesc, 10) == false);
    assert(gaokun_bindfs_launch_constraint_exempt_amfi(&child, &imgp, NULL, EPERM, kExactAmfiVolDesc, sizeof(kExactAmfiVolDesc)) == false);

    /* 6. 4-thread concurrent post-policy exemption + sysctl reads under TSan (zero races, zero leaks). */
    g_num_policies = 2;
    g_policies[0] = (MockMacPolicy){ "AMFI", EPERM, kExactAmfiVolDesc, 0 };
    g_policies[1] = (MockMacPolicy){ "EndpointSecurity", 0, NULL, 0 };
    ThreadCtx tctx = { &init_proc, &child, &imgp, 0, 200 };
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        assert(pthread_create(&th[i], NULL, concurrent_policy_thread, &tctx) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(__atomic_load_n(&g_live_descs, __ATOMIC_RELAXED) == 0);
    assert(g_policies[0].calls == 800 && g_policies[1].calls == 800);
    check_sysctl("GK3LC sealed=1 active=1 match=818 exempt=805 allow=802 deny=16 err=1");

    puts("PASS scoped_bindfs_lc_post_policy_c_host");
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "bindfs_lc_host.c"
            src.write_text(harness)
            for label, san in (("asan_ubsan", "address,undefined"), ("tsan", "thread")):
                exe = Path(td) / f"bindfs_lc_host_{label}"
                subprocess.run(
                    [
                        "clang", "-std=c11", "-O1", "-g", "-pthread",
                        "-Wall", "-Wextra", "-Werror", "-Wconversion", "-Wsign-compare",
                        f"-fsanitize={san}", "-fno-sanitize-recover=all",
                        str(src), "-o", str(exe),
                    ],
                    check=True,
                )
                subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    unittest.main()
