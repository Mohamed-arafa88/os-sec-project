#ifndef COMMON_H
#define COMMON_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/* exit code 3: must not collide with PROBE_ALLOWED (1) / PROBE_ERROR (2) */
#define die(what) do { fprintf(stderr, "%s: %s\n", (what), strerror(errno)); exit(3); } while (0)
#define die_msg(msg) do { fprintf(stderr, "%s\n", (msg)); exit(3); } while (0)

#endif
