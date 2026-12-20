#ifndef CONFINE_H
#define CONFINE_H
#include <stdbool.h>
#include <sys/types.h>

struct confine_opts {
    const char *user;      /* unprivileged account, default "confd" */
    int listen_fd;         /* the already-bound listener (seccomp pins accept4 to it) */
    bool no_privdrop;      /* test-only switches */
    bool no_seccomp;
    bool no_mac;
};

/* Applies, in order: [open MAC fds], privdrop + verify, NO_NEW_PRIVS,
 * seccomp, MAC. Aborts on any failure. */
void confine(const struct confine_opts *o);

#endif
