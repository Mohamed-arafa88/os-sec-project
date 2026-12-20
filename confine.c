/* confine.c - the three independent confinement layers.
 *
 *   1. privilege drop   (setgroups -> setgid -> setuid, then proved irreversible)
 *   2. seccomp          (default-deny allowlist, libseccomp)
 *   3. AppArmor         (change_profile into "confined_d", enforce mode)
 *
 * Order is dictated by the assignment: privdrop, NO_NEW_PRIVS, seccomp, MAC.
 * Because seccomp is loaded BEFORE the MAC transition, and the transition
 * needs open()/write() on /proc/self/attr/ files, we open those two descriptors
 * early (while we are still root and unfiltered) and let the seccomp filter
 * allow exactly one write() and one pread64() on exactly those fd numbers.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <pwd.h>
#include <seccomp.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"

#define MAC_PROFILE "confined_d"

static int mac_wfd = -1;   /* write-only fd on attr/current (for changeprofile) */
static int mac_rfd = -1;   /* read-only  fd on attr/current (to verify label)  */

/* ------------------------------------------------------------------ */
/* Startup step 3: open what we will need later                        */
/* ------------------------------------------------------------------ */
static void mac_prepare(void)
{
    /* Kernels >= 6.2 expose the per-LSM file; older ones only attr/current. */
    static const char *const paths[] = {
        "/proc/self/attr/apparmor/current",
        "/proc/self/attr/current",
    };
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) {
        int w = open(paths[i], O_WRONLY | O_CLOEXEC);
        if (w < 0) continue;
        int r = open(paths[i], O_RDONLY | O_CLOEXEC);
        if (r < 0) die("open attr/current (read)");
        mac_wfd = w;
        mac_rfd = r;
        return;
    }
    die_msg("AppArmor interface not available (/proc/self/attr/): "
            "refusing to run without MAC confinement");
}

/* ------------------------------------------------------------------ */
/* Layer 1: privilege drop                                             */
/* ------------------------------------------------------------------ */
static void drop_bounding_set(void)
{
    /* Defence in depth: cap the bounding set so no capability could ever
     * be regained through exec. Loop until EINVAL (past CAP_LAST_CAP). */
    for (int cap = 0; ; cap++) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) {
            if (errno == EINVAL) break;
            die("prctl(PR_CAPBSET_DROP)");
        }
    }
}

/* Set permitted = effective = {CAP_MAC_OVERRIDE} (keep=true) or {} (keep=false).
 * Raw capset(2): lowering is always allowed, raising never is. */
static int set_caps(bool keep)
{
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2];
    memset(d, 0, sizeof d);
    if (keep) d[CAP_MAC_OVERRIDE / 32].permitted = d[CAP_MAC_OVERRIDE / 32].effective =
                  1u << (CAP_MAC_OVERRIDE % 32);
    return (int)syscall(SYS_capset, &h, d);
}

static void verify_drop(uid_t uid, gid_t gid)
{
    uid_t r, e, s;
    gid_t gr, ge, gs;

    if (getresuid(&r, &e, &s) != 0) die("getresuid");
    if (getresgid(&gr, &ge, &gs) != 0) die("getresgid");
    if (r != uid || e != uid || s != uid)
        die_msg("uid not fully dropped (saved-root id may remain)");
    if (gr != gid || ge != gid || gs != gid)
        die_msg("gid not fully dropped (saved-root id may remain)");
    if (getgroups(0, NULL) != 0)
        die_msg("supplementary groups remain");

    /* The proof: every attempt to become root again must fail. */
    if (setuid(0) == 0 || setgid(0) == 0 ||
        setresuid(0, 0, 0) == 0 || setresgid(0, 0, 0) == 0)
        die_msg("privilege drop is reversible");
}

static void drop_privileges(const char *user, bool keep_mac_cap)
{
    struct passwd *pw = getpwnam(user);
    if (!pw) die_msg("unknown user");
    if (pw->pw_uid == 0 || pw->pw_gid == 0)
        die_msg("refusing to 'drop' to a root uid/gid");

    uid_t uid = pw->pw_uid;
    gid_t gid = pw->pw_gid;

    /* No core dumps: a crash must not write process memory to disk. */
    struct rlimit nocore = { 0, 0 };
    if (setrlimit(RLIMIT_CORE, &nocore) != 0) die("setrlimit(RLIMIT_CORE)");

    drop_bounding_set();                 /* needs CAP_SETPCAP, so do it first */

    /* Newer Ubuntu sets kernel.apparmor_restrict_unprivileged_unconfined=1:
     * a profile change by an unprivileged task is then converted to
     * *stacking* (label "confined_d//&unconfined"), which the harness
     * rejects. Measured on Ubuntu 26.04 (bisecting caps 0-40): the task
     * is exempt only if it holds CAP_MAC_OVERRIDE. So keep exactly that one
     * capability across setuid() and shed it right after the transition. */
    if (keep_mac_cap && prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0)
        die("prctl(PR_SET_KEEPCAPS)");

    /* ORDER MATTERS (report Q1): setgroups() and setgid() both need
     * CAP_SETGID, which is lost the instant setuid() leaves uid 0. */
    if (setgroups(0, NULL) != 0) die("setgroups");
    if (setgid(gid) != 0)        die("setgid");
    if (setuid(uid) != 0)        die("setuid");

    if (keep_mac_cap) {
        /* uid changed 0 -> nonzero: permitted survived (KEEPCAPS), effective
         * was cleared. Shrink permitted to MAC_OVERRIDE only and re-raise it. */
        if (prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0) die("prctl(KEEPCAPS off)");
        if (set_caps(true) != 0) die("capset(keep MAC_OVERRIDE)");
    }

    verify_drop(uid, gid);
}

/* ------------------------------------------------------------------ */
/* NO_NEW_PRIVS                                                        */
/* ------------------------------------------------------------------ */
static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) die("prctl(PR_SET_NO_NEW_PRIVS)");
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) die_msg("NO_NEW_PRIVS not set");
}

/* ------------------------------------------------------------------ */
/* Layer 2: seccomp                                                    */
/* ------------------------------------------------------------------ */
static void install_seccomp(const struct confine_opts *o)
{
    /* KILL_PROCESS: a syscall outside the allowlist means the process is
     * compromised or buggy. Fail closed: no EPERM for shellcode to inspect
     * and route around, and the harness sees SIGSYS. libseccomp also pins
     * the native arch, so foreign-ABI (e.g. 32-bit int 0x80) calls are killed. */
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) die("seccomp_init");

    /* Audit-log kills (best effort; needs kernel >= 4.14). */
    (void)seccomp_attr_set(ctx, SCMP_FLTATR_CTL_LOG, 1);

    int rc = 0;
#define ALLOW(sys, ...) \
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(sys), __VA_ARGS__)

    /* accept loop: listener multiplexing + accepting, pinned to the listener */
    ALLOW(poll,    1, SCMP_A1(SCMP_CMP_LE, 1));                 /* nfds <= 1  */
    ALLOW(accept4, 1, SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)o->listen_fd));

    /* client I/O: only on fds >= 3 (never stdio); never raise SIGPIPE */
    ALLOW(recvfrom, 1, SCMP_A0(SCMP_CMP_GE, 3));
    ALLOW(sendto,   2, SCMP_A0(SCMP_CMP_GE, 3),
                       SCMP_A3(SCMP_CMP_MASKED_EQ, MSG_NOSIGNAL, MSG_NOSIGNAL));
    ALLOW(close,   0);

    /* logging: write() only to stderr */
    ALLOW(write,   1, SCMP_A0(SCMP_CMP_EQ, 2));

    /* connection deadline (normally served by the vDSO, no syscall) */
    ALLOW(clock_gettime, 1, SCMP_A0(SCMP_CMP_EQ, CLOCK_MONOTONIC));

    /* shutdown + signal handler return */
    ALLOW(exit_group,   0);
    ALLOW(rt_sigreturn, 0);

    /* The one-shot MAC transition (step 8): exactly these two fds. */
    if (!o->no_mac) {
        /* one-shot: shed CAP_MAC_OVERRIDE right after the transition. capset
         * can only ever LOWER caps; once empty it can do nothing at all. */
        ALLOW(capset, 0);
        ALLOW(write,   1, SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)mac_wfd));
        ALLOW(pread64, 1, SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)mac_rfd));
    }
#undef ALLOW
    if (rc != 0) die_msg("seccomp_rule_add failed");

    if (seccomp_load(ctx) != 0) die("seccomp_load");
    seccomp_release(ctx);
}

/* ------------------------------------------------------------------ */
/* Layer 3: AppArmor                                                   */
/* ------------------------------------------------------------------ */
static void enter_mac(void)
{
    /* Equivalent of aa_change_profile("confined_d"), written by hand so we
     * need no libapparmor and no open() after seccomp is loaded. */
    static const char cmd[] = "changeprofile " MAC_PROFILE;
    ssize_t n = write(mac_wfd, cmd, sizeof cmd - 1);
    if (n != (ssize_t)(sizeof cmd - 1))
        die("AppArmor changeprofile (is the profile loaded? aa-status)");
    if (close(mac_wfd) != 0) die("close mac_wfd");
    mac_wfd = -1;

    /* Verify: confined, right profile, enforce mode (not complain). */
    char label[256];
    ssize_t r = pread(mac_rfd, label, sizeof label - 1, 0);
    if (r <= 0) die("read AppArmor label");
    label[r] = '\0';
    if (close(mac_rfd) != 0) die("close mac_rfd");
    mac_rfd = -1;

    if (strncmp(label, MAC_PROFILE, strlen(MAC_PROFILE)) != 0 ||
        strstr(label, "unconfined"))
        die_msg("still unconfined after changeprofile");
    if (!strstr(label, "(enforce)"))
        die_msg("profile is not in enforce mode");

    /* Shed the last capability: from here on the process holds none. */
    if (set_caps(false) != 0) die("capset(drop all)");
}

/* ------------------------------------------------------------------ */
void confine(const struct confine_opts *o)
{
    if (!o->no_mac)      mac_prepare();               /* step 3: open fds early */
    if (!o->no_privdrop) drop_privileges(o->user, !o->no_mac); /* steps 4-5 */
    set_no_new_privs();                               /* step 6 */
    if (!o->no_seccomp)  install_seccomp(o);          /* step 7 */
    if (!o->no_mac)      enter_mac();                 /* step 8 */
}
