/* confined_d - ECHO-UPPER over TCP, confined by privdrop + seccomp + AppArmor.
 *
 * Startup order (see confine.c for the layers themselves):
 *   1 parse args   2 bind listener (root, before drop)   3-8 confine()   9 accept loop
 *
 * After confine() the process may only: poll, accept4 (on the listener),
 * recvfrom/sendto (on client fds), close, write (to stderr), clock_gettime,
 * exit_group, rt_sigreturn.  So the serve loop below uses static buffers
 * (no malloc), no stdio, and hand-rolled logging via a single write(2,...).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"
#include "probes.h"
#include "tests/extra_probes.h"

#define MAX_LINE      1024          /* bytes, excluding the newline          */
#define IDLE_MS       10000         /* max wait for the next byte            */
#define CONN_MAX_MS   30000         /* hard cap on one connection's lifetime */

static volatile sig_atomic_t g_stop;
static void on_term(int sig) { (void)sig; g_stop = 1; }

/* ---- logging: stderr only, one write() per message, no stdio ---------- */
static void logmsg(const char *msg)
{
    char buf[160];
    size_t n = strlen(msg);
    if (n > sizeof buf - 2) n = sizeof buf - 2;
    memcpy(buf, msg, n);
    buf[n++] = '\n';
    ssize_t r = write(2, buf, n);
    (void)r;                          /* nothing sane to do if stderr is gone */
}

/* ---- setup (runs as root, before confinement) ------------------------- */
static int make_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) die("socket");
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0) die("setsockopt");

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    if (inet_pton(AF_INET, "127.0.0.1", &a.sin_addr) != 1) die_msg("inet_pton");
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) die("bind");
    if (listen(fd, 8) < 0) die("listen");
    return fd;
}

/* ---- serving (runs confined) ------------------------------------------ */
static long now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Wait until fd is ready or the deadline passes. 1 = ready, 0 = timeout/stop. */
static int wait_fd(int fd, short ev, long deadline)
{
    for (;;) {
        long left = deadline - now_ms();
        if (left <= 0 || g_stop) return 0;
        if (left > IDLE_MS) left = IDLE_MS;
        struct pollfd p = { .fd = fd, .events = ev };
        int r = poll(&p, 1, (int)left);
        if (r > 0) return 1;
        if (r == 0) return 0;
        if (errno != EINTR) return 0;
    }
}

static int send_all(int fd, const char *b, size_t n, long deadline)
{
    while (n) {
        if (!wait_fd(fd, POLLOUT, deadline)) return -1;
        ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
        if (w < 0) { if (errno == EINTR || errno == EAGAIN) continue; return -1; }
        b += w; n -= (size_t)w;
    }
    return 0;
}

static void upper(char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (s[i] >= 'a' && s[i] <= 'z') s[i] = (char)(s[i] - 'a' + 'A');
}

/* One client: echo each complete line uppercased. Close on EOF, on a line
 * longer than MAX_LINE, on idle timeout, or after CONN_MAX_MS. */
static void handle_client(int fd)
{
    static char buf[MAX_LINE + 1];              /* MAX_LINE bytes + '\n' */
    size_t len = 0;
    long deadline = now_ms() + CONN_MAX_MS;

    for (;;) {
        if (!wait_fd(fd, POLLIN, deadline)) { logmsg("client: timeout"); return; }
        ssize_t r = recv(fd, buf + len, sizeof buf - len, 0);
        if (r == 0) return;                                  /* EOF */
        if (r < 0) { if (errno == EINTR || errno == EAGAIN) continue; return; }
        len += (size_t)r;

        size_t start = 0;
        for (size_t i = start; i < len; i++) {
            if (buf[i] != '\n') continue;
            upper(buf + start, i - start + 1);
            if (send_all(fd, buf + start, i - start + 1, deadline) < 0) return;
            start = i + 1;
        }
        if (start) { memmove(buf, buf + start, len - start); len -= start; }

        if (len == sizeof buf) {                    /* 1025 bytes, no newline */
            logmsg("client: line too long, closing");
            return;
        }
    }
}

/* Serve up to max_clients (0 = forever). Returns number served. */
static int serve(int lfd, int max_clients, int first_wait_ms)
{
    int served = 0;
    while (!g_stop && (max_clients == 0 || served < max_clients)) {
        struct pollfd p = { .fd = lfd, .events = POLLIN };
        int r = poll(&p, 1, first_wait_ms ? first_wait_ms : 1000);
        if (r == 0 && first_wait_ms) break;                 /* one-shot: gave up */
        if (r <= 0) continue;                               /* EINTR / idle tick */

        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;                              /* EAGAIN, ECONNABORTED... */
        handle_client(cfd);
        close(cfd);
        served++;
    }
    return served;
}

int main(int argc, char **argv)
{
    int port = 9000;
    const char *probe = NULL;
    struct confine_opts o = { .user = "confd", .listen_fd = -1 };

    enum { OPT_PROBE = 256, OPT_NOSEC, OPT_NOMAC, OPT_NOPD };
    static const struct option longopts[] = {
        { "probe",        required_argument, 0, OPT_PROBE },
        { "no-seccomp",   no_argument,       0, OPT_NOSEC },
        { "no-mac",       no_argument,       0, OPT_NOMAC },
        { "no-privdrop",  no_argument,       0, OPT_NOPD  },
        { 0, 0, 0, 0 }
    };

    int c;
    while ((c = getopt_long(argc, argv, "p:", longopts, NULL)) != -1) {
        switch (c) {
        case 'p': {
            char *end;
            long v = strtol(optarg, &end, 10);
            if (*end || v < 1 || v > 65535) die_msg("bad port");
            port = (int)v;
            break;
        }
        case OPT_PROBE: probe = optarg;       break;
        case OPT_NOSEC: o.no_seccomp = true;  break;
        case OPT_NOMAC: o.no_mac = true;      break;
        case OPT_NOPD:  o.no_privdrop = true; break;
        default: return 2;
        }
    }

    if (geteuid() != 0 && !o.no_privdrop)
        die_msg("must start as root (to drop privileges); see Makefile 'test'");

    struct sigaction sa = { .sa_handler = on_term };      /* no SA_RESTART */
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) || sigaction(SIGINT, &sa, NULL)) die("sigaction");
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) die("signal(SIGPIPE)");

    int lfd = make_listener(port);          /* 2: bind while still root */
    o.listen_fd = lfd;
    confine(&o);                            /* 3-8: drop, NNP, seccomp, MAC */

    if (probe) {
        probe_result r;
        if (!strcmp(probe, "echo_works")) { /* liveness control, in-process */
            r = serve(lfd, 1, 5000) == 1 ? PROBE_ALLOWED : PROBE_ERROR;
        } else {
            r = run_probe(probe);
            if (r == PROBE_ERROR) r = run_extra_probe(probe);
        }
        _exit((int)r);                      /* SIGSYS death = BLOCKED to the harness */
    }

    logmsg("confined_d: listening, confined");
    serve(lfd, 0, 0);                       /* 9: accept loop */
    logmsg("confined_d: stopping");
    return 0;
}
