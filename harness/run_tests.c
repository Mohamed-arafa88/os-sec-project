/* Build: gcc -Wall -Wextra -o run_tests harness/run_tests.c probes.c
 * Run as root from the repo root (the daemon must start as root). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../probes.h"

static int failures;

static void report(const char *name, int ok, const char *detail)
{
    printf("%-34s %s  %s\n", name, ok ? "PASS" : "FAIL", detail);
    if (!ok) failures++;
}

static pid_t spawn(char *const argv[])
{
    pid_t p = fork();
    if (p == 0) {
        int dn = open("/dev/null", O_WRONLY);
        dup2(dn, 2);
        alarm(5);                          /* hung daemon -> SIGALRM -> ERROR */
        execv("./confined_d", argv);
        _exit(127);
    }
    return p;
}

/* 0 = blocked, 1 = allowed, 2 = error */
static int run_one(const char *probe, const char *flag)
{
    char *argv[6]; int i = 0;
    argv[i++] = "confined_d";
    argv[i++] = "--probe"; argv[i++] = (char *)probe;
    if (flag) argv[i++] = (char *)flag;
    argv[i] = NULL;

    int st;
    pid_t p = spawn(argv);
    waitpid(p, &st, 0);
    if (WIFSIGNALED(st)) return WTERMSIG(st) == SIGSYS ? 0 : 2;
    if (WIFEXITED(st) && WEXITSTATUS(st) <= 2) return WEXITSTATUS(st);
    return 2;                              /* daemon aborted during setup */
}

static void probe_catalog(const char *flag, const char *label)
{
    for (int i = 0; probe_names[i]; i++) {
        char nm[64], det[32];
        int r = run_one(probe_names[i], flag);
        snprintf(nm, sizeof nm, "%s%s%s", label, *label ? ":" : "", probe_names[i]);
        snprintf(det, sizeof det, "(%s)", r == 0 ? "blocked" : r == 1 ? "ALLOWED" : "error");
        report(nm, r == 0, det);
    }
}

static int connect_retry(int port)
{
    for (int i = 0; i < 50; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) return fd;
        close(fd);
        usleep(100000);
    }
    return -1;
}

static int read_file(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -1;
    buf[r] = 0;
    return 0;
}

static void liveness_and_state(void)
{
    char *argv[] = { "confined_d", "-p", "9100", NULL };
    pid_t p = spawn(argv);

    int fd = connect_retry(9100);
    char buf[256] = {0};
    if (fd >= 0) {
        write(fd, "hello\n", 6);
        read(fd, buf, sizeof buf - 1);
        close(fd);
    }
    report("echo_works (liveness)", fd >= 0 && !strcmp(buf, "HELLO\n"), "");

    char path[64], st[4096];
    snprintf(path, sizeof path, "/proc/%d/status", p);
    if (read_file(path, st, sizeof st) == 0) {
        unsigned r = 0, e = 0, s = 0; int nnp = -1, sec = -1;
        char *l;
        if ((l = strstr(st, "\nUid:")))         sscanf(l, "\nUid: %u %u %u", &r, &e, &s);
        if ((l = strstr(st, "\nNoNewPrivs:")))  sscanf(l, "\nNoNewPrivs: %d", &nnp);
        if ((l = strstr(st, "\nSeccomp:")))     sscanf(l, "\nSeccomp: %d", &sec);
        int groups_empty = 0;
        if ((l = strstr(st, "\nGroups:"))) {
            l += 8;
            while (*l == ' ' || *l == '\t') l++;
            groups_empty = (*l == '\n' || *l == 0);
        }
        report("state: uid/euid/suid nonzero", r && e && s, "");
        report("state: Groups empty", groups_empty, "");
        report("state: NoNewPrivs == 1", nnp == 1, "");
        report("state: Seccomp == 2 (filter)", sec == 2, "");
    } else {
        report("state: read /proc status", 0, "");
    }

    snprintf(path, sizeof path, "/proc/%d/attr/current", p);
    char lab[256] = {0};
    int ok = read_file(path, lab, sizeof lab) == 0 && lab[0] && !strstr(lab, "unconfined");
    report("state: MAC label confined", ok, lab);

    kill(p, SIGKILL);
    waitpid(p, NULL, 0);
}

int main(void)
{
    if (geteuid() != 0) { fprintf(stderr, "run as root\n"); return 2; }

    probe_catalog(NULL, "");
    liveness_and_state();

    /* Layer isolation: the two remaining layers must still block these. */
    int r;
    r = run_one("exec_sh", "--no-seccomp");  report("isolate:no-seccomp:exec_sh",   r == 0, "");
    r = run_one("exec_sh", "--no-mac");      report("isolate:no-mac:exec_sh",       r == 0, "");
    r = run_one("read_shadow", "--no-privdrop"); report("isolate:no-privdrop:read_shadow", r == 0, "");
    r = run_one("regain_root", "--no-seccomp");  report("isolate:no-seccomp:regain_root",  r == 0, "");

    printf("\n%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
