# Seccomp allowlist for `confined_d`

Default action: **`SCMP_ACT_KILL_PROCESS`** (fail closed). After `confine()` the daemon only
needs to accept TCP clients and echo lines, so anything else means a bug or a compromise.
Returning `EPERM` would let injected code probe the filter and fall back to other paths;
killing it gives it nothing, and the harness observes `SIGSYS`. libseccomp also pins the
native architecture, so foreign-ABI (e.g. 32-bit `int 0x80`) syscalls hit the default action.

`SCMP_FLTATR_CTL_LOG` is set so kills are written to the audit log (best effort).

| Syscall | Argument filter | Why it is needed |
|---|---|---|
| `poll` | `nfds <= 1` | Wait on the listener (with a 1 s tick for SIGTERM) and on one client with a timeout. |
| `accept4` | `fd == listener fd` | Accept connections. Cannot be used on any other descriptor. |
| `recvfrom` | `fd >= 3` | glibc `recv()`. Read client bytes. Never usable on stdin/stdout/stderr. |
| `sendto` | `fd >= 3`, `flags & MSG_NOSIGNAL` | glibc `send()`. Write the uppercased reply; `MSG_NOSIGNAL` is enforced so a dead peer cannot raise SIGPIPE. |
| `close` | none | Close finished client sockets (fd numbers are dynamic). |
| `write` | `fd == 2` | Log to stderr only (no log file exists, none can be opened). |
| `clock_gettime` | `clk == CLOCK_MONOTONIC` | Per-connection deadline (slow-client defence). Normally served by the vDSO; allowed as the fallback when no vDSO exists. |
| `exit_group` | none | Normal exit / `_exit()` after a probe. |
| `rt_sigreturn` | none | Return from the SIGTERM/SIGINT handler that lets the daemon stop cleanly. |
| `write` | `fd == MAC write fd` | **One-shot** (step 8): writes `changeprofile confined_d`. Only the fd number opened before the drop. Not installed with `--no-mac`. |
| `capset` | none (pointer args) | **One-shot** (step 8): after the transition the daemon sheds its single remaining capability, `CAP_MAC_OVERRIDE`, which newer AppArmor requires (with `kernel.apparmor_restrict_unprivileged_unconfined=1`) to make a clean, non-stacked profile change. `capset` can only lower capabilities, so once the set is empty the call can do nothing. Not installed with `--no-mac`. |
| `pread64` | `fd == MAC read fd` | **One-shot**: reads back `/proc/self/attr/current` to verify the label is `confined_d (enforce)`. Not installed with `--no-mac`. |

## Deliberately absent (and what blocks it)

| Not allowed | Examples of what it prevents |
|---|---|
| `execve`, `execveat` | spawning `/bin/sh`, fileless exec |
| `fork`, `vfork`, `clone`, `clone3` | new processes / threads |
| `socket`, `connect`, `bind`, `listen`, `socketpair` | any new socket (raw, UDP, AF_UNIX, outbound TCP) |
| `open`, `openat`, `openat2`, `creat` | reading `/etc/shadow`, writing `/etc/passwd`, any path |
| `ptrace`, `process_vm_*`, `kill`, `tkill` | debugging/signalling other processes |
| `mount`, `umount2`, `pivot_root`, `chroot`, `unshare`, `setns` | filesystem and namespace tricks |
| `setuid`/`setgid`/`setre*`/`setres*`/`setgroups` | regaining privilege |
| `prctl`, `seccomp` | altering NO_NEW_PRIVS or the filter |
| `io_uring_*`, `memfd_create`, `bpf`, `perf_event_open`, `userfaultfd` | common sandbox-escape / kernel-attack primitives |
| `mmap`, `brk`, `mprotect` | not needed: after confinement the daemon uses only static buffers and no stdio, so no heap growth and no new executable mappings |

Validated empirically (`--no-mac` run, Ubuntu 24.04 userland): the filter loads and the daemon serves
traffic (1024/1025-byte lines, split lines, idle timeout, SIGTERM) without a `SIGSYS`, and every
catalog probe dies with `SIGSYS`. The three one-shot MAC rows (`write`/`pread64` on the attr fds, `capset`) are only
installed when AppArmor is active, so they must be re-checked on the Ubuntu VM with `sudo make test`.
