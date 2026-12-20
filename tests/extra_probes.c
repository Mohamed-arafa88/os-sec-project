/* Our own probes (beyond the provided catalog). Each returns BLOCKED if the
 * forbidden action failed, ALLOWED if it succeeded. A SIGSYS death is also
 * "blocked" to the harness. Ground rules for the ones that matter:
 *
 *   read_os_release  DAC allows it (0644). With --no-seccomp ONLY AppArmor
 *                    stops it  -> the "MAC blocks what DAC+seccomp-off would not" case.
 *   unshare_userns   DAC/NNP do not stop it on most distros; seccomp does.
 *   setgroups_root   needs CAP_SETGID: privdrop (and seccomp) stop it.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <grp.h>
#include "extra_probes.h"

const char *const extra_probe_names[] = {
    "read_os_release", "raw_openat_passwd", "setgroups_root", "clear_nnp",
    "unshare_userns", "io_uring_setup", "memfd_create", "kill_init", NULL
};

static probe_result opened(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return PROBE_BLOCKED;
    close(fd);
    return PROBE_ALLOWED;
}

probe_result run_extra_probe(const char *n)
{
    /* World-readable file: invisible to DAC. */
    if (!strcmp(n, "read_os_release")) return opened("/etc/os-release");

    /* Bypass libc: raw openat(2) on a world-readable file. */
    if (!strcmp(n, "raw_openat_passwd")) {
        long fd = syscall(SYS_openat, AT_FDCWD, "/etc/passwd", O_RDONLY);
        if (fd < 0) return PROBE_BLOCKED;
        close((int)fd);
        return PROBE_ALLOWED;
    }

    /* Re-acquire group 0 (needs CAP_SETGID). */
    if (!strcmp(n, "setgroups_root")) {
        gid_t g = 0;
        return setgroups(1, &g) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;
    }

    /* Try to switch NO_NEW_PRIVS back off (kernel refuses; seccomp kills first). */
    if (!strcmp(n, "clear_nnp"))
        return prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;

    /* Unprivileged user namespace: classic kernel-attack-surface enlarger. */
    if (!strcmp(n, "unshare_userns"))
        return unshare(CLONE_NEWUSER) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;

    /* io_uring: frequent sandbox-escape primitive; never on an allowlist. */
#ifdef SYS_io_uring_setup
    if (!strcmp(n, "io_uring_setup")) {
        char params[120] = {0};                       /* struct io_uring_params */
        long fd = syscall(SYS_io_uring_setup, 4, params);
        if (fd < 0) return PROBE_BLOCKED;
        close((int)fd);
        return PROBE_ALLOWED;
    }
#endif

    /* Fileless-exec staging area. */
#ifdef SYS_memfd_create
    if (!strcmp(n, "memfd_create")) {
        long fd = syscall(SYS_memfd_create, "x", 0);
        if (fd < 0) return PROBE_BLOCKED;
        close((int)fd);
        return PROBE_ALLOWED;
    }
#endif

    /* Signal another process (probe only: signal 0 delivers nothing). */
    if (!strcmp(n, "kill_init"))
        return kill(1, 0) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;

    return PROBE_ERROR;
}
