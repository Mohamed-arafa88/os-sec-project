#ifndef PROBES_H
#define PROBES_H

typedef enum { PROBE_BLOCKED = 0, PROBE_ALLOWED = 1, PROBE_ERROR = 2 } probe_result;

/* Runs one forbidden action. Returns BLOCKED if it failed, ALLOWED if it
 * succeeded, ERROR for an unknown probe name. */
probe_result run_probe(const char *name);

extern const char *const probe_names[];   /* NULL-terminated */

#endif
