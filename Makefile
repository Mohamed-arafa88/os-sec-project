CC      ?= gcc
CFLAGS  ?= -O2 -g -std=gnu11 -Wall -Wextra -Werror -Wshadow -Wformat=2 \
           -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS ?= -pie -Wl,-z,relro,-z,now
LDLIBS  := -lseccomp

DAEMON_SRC := confined_d.c confine.c probes.c tests/extra_probes.c
PROFILE    := policy/usr.local.bin.confined_d

.PHONY: all test clean lint-policy load-policy install-policy user

all: confined_d run_tests

confined_d: $(DAEMON_SRC) common.h confine.h probes.h tests/extra_probes.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(DAEMON_SRC) $(LDLIBS)

run_tests: harness/run_tests.c probes.c probes.h
	$(CC) -O2 -Wall -Wextra -o $@ harness/run_tests.c probes.c

# Syntax-check the AppArmor profile without touching the kernel (safe anywhere).
lint-policy:
	apparmor_parser -Q -K $(PROFILE)

# Dedicated unprivileged account (not "nobody").
user:
	@id confd >/dev/null 2>&1 || \
	  useradd --system --no-create-home --shell /usr/sbin/nologin confd

# Load the profile into the running kernel in ENFORCE mode (no attachment path:
# the daemon enters it itself via changeprofile, after dropping privileges).
load-policy:
	@if [ -d /sys/kernel/security/apparmor ]; then \
	  apparmor_parser -r -W $(PROFILE) && echo "profile loaded"; \
	else echo "WARNING: AppArmor not enabled on this kernel; MAC layer cannot work"; fi

install-policy: lint-policy
	install -m 0644 $(PROFILE) /etc/apparmor.d/usr.local.bin.confined_d
	apparmor_parser -r /etc/apparmor.d/usr.local.bin.confined_d

test: all user load-policy
	@test "$$(id -u)" = 0 || { echo "run with sudo"; exit 2; }
	./run_tests
	@echo; echo "== extra probes (tests/) =="; sh tests/run_extra.sh

clean:
	rm -f confined_d run_tests
