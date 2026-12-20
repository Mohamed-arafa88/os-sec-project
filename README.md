# confined_d - OS Security project

ECHO-UPPER TCP daemon on 127.0.0.1 confined by three independent layers:
privilege drop -> NO_NEW_PRIVS + seccomp (libseccomp) -> AppArmor profile.

    sudo apt install libseccomp-dev apparmor apparmor-utils gcc make strace   # Ubuntu 22.04+ VM
    make                 # builds confined_d + run_tests (-Wall -Wextra -Werror)
    make lint-policy     # parse-check the AppArmor profile only
    sudo make test       # creates user confd, loads profile (enforce), runs harness + tests/run_extra.sh
    sudo make install-policy   # optional: persist profile in /etc/apparmor.d

Layout: `confined_d.c` daemon, `confine.c/.h` the three layers, `policy/` AppArmor,
`syscalls.md` allowlist, `tests/` extra probes, `harness/` + `probes.*` as provided
(replace with the grader's copies), `Report.pdf` write-up.

Test-only switches: `--no-privdrop`, `--no-seccomp`, `--no-mac`, `--probe NAME`, `-p PORT`.
Setup aborts exit with status 3 so they can never be mistaken for PROBE_ALLOWED/ERROR.
Run only inside a VM (a bad profile can lock services out).
