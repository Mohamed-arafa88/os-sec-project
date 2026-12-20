#ifndef EXTRA_PROBES_H
#define EXTRA_PROBES_H
#include "../probes.h"

extern const char *const extra_probe_names[];          /* NULL-terminated */
probe_result run_extra_probe(const char *name);        /* PROBE_ERROR if unknown */

#endif
