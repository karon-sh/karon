---
title: "Self-confining a zero-CGO Go security agent with Linux Landlock LSM"
published: false
description: "How we built pure-Go, zero-dependency Linux Landlock confinement for karon-agent using syscalls 444/445/446, packed 12-byte UAPI structs, and AllThreadsSyscall."
tags: go, linux, security, systems
canonical_url: https://karon.sh
---
<!-- Hashnode frontmatter: slug: pure-go-linux-landlock-lsm-allthreadssyscall | subtitle: Raw syscalls 444/445/446, packed 12-byte UAPI structs, CGO=1 AllThreadsSyscall traps, and symlink escape defenses in 743 lines of Go | tags: golang, linux, security, systems-programming -->

Telling a security team that a host discovery agent is read-only and never touches secrets is easy. Proving it when a config file is wrong or a parser hits hostile input is harder. If the process still holds open filesystem permissions, one bad `filepath.Join` can read `/etc/shadow` or `/root/.ssh/id_rsa`.

For [Karon](https://github.com/karon-sh/karon) (`karon-agent`), we wanted the Linux kernel itself to reject those reads without relaxing four constraints we already enforce. The binary stays `CGO_ENABLED=0` across `linux/amd64`, `linux/arm64`, `linux/s390x`, and `linux/ppc64le` (alongside macOS, Windows, and AIX builds). `go.mod` takes zero new dependencies. Memory stays under `10 MiB` RAM with `GOMAXPROCS(1)`. And the default posture allows zero filesystem writes, granting bounded write access only to an explicitly configured `spool_dir` or `enroll_dir` while blocking `/home`, `/root`, `/etc/shadow`, `.ssh`, `.aws`, `.kube`, and SSH or IPsec private keys.

Linux 5.13+ gives us Landlock LSM, an unprivileged, stackable, path-based Mandatory Access Control mechanism a process can install on itself at startup and never revoke. Writing the confinement directly against the kernel UAPI took 314 lines in `internal/agent/landlock_linux.go` and 429 lines in `internal/agent/landlock_plan.go`, and turned up several sharp kernel and Go runtime edge cases along the way.

## Syscall numbers, UAPI constants, and why we omit EXECUTE

Landlock exposes three syscalls. Because it merged in Linux 5.13 on the unified asm-generic syscall table, all three syscall numbers and the `O_PATH` open flag are identical across `amd64`, `arm64`, `s390x`, and `ppc64le`:

```go
const (
    sysLandlockCreateRuleset uintptr = 444
    sysLandlockAddRule       uintptr = 445
    sysLandlockRestrictSelf  uintptr = 446

    prSetNoNewPrivs uintptr = 38
    linuxOPath      int     = 0x200000 // 010000000 octal on amd64, arm64, s390x, ppc64le

    landlockCreateRulesetVersion uintptr = 1 << 0
    landlockRulePathBeneath      uintptr = 1

    // ABI v1 filesystem access rights (include/uapi/linux/landlock.h).
    landlockAccessFSExecute    uint64 = 1 << 0
    landlockAccessFSWriteFile  uint64 = 1 << 1
    landlockAccessFSReadFile   uint64 = 1 << 2
    landlockAccessFSReadDir    uint64 = 1 << 3
    landlockAccessFSRemoveDir  uint64 = 1 << 4
    landlockAccessFSRemoveFile uint64 = 1 << 5
    landlockAccessFSMakeChar   uint64 = 1 << 6
    landlockAccessFSMakeDir    uint64 = 1 << 7
    landlockAccessFSMakeReg    uint64 = 1 << 8
    landlockAccessFSMakeSock   uint64 = 1 << 9
    landlockAccessFSMakeFifo   uint64 = 1 << 10
    landlockAccessFSMakeBlock  uint64 = 1 << 11
    landlockAccessFSMakeSym    uint64 = 1 << 12
    // ABI v3 filesystem access right.
    landlockAccessFSTruncate uint64 = 1 << 14
)
```

In `landlockHandledAccessFS(abiVersion int)`, we intentionally leave `LANDLOCK_ACCESS_FS_EXECUTE` out of `HandledAccessFS`. Landlock denies every bit included in `HandledAccessFS` unless a rule grants it back. Keeping `EXECUTE` out of the mask is an explicit trade-off: Landlock is not acting as a binary execution allowlist here. Instead, `karon-agent`'s trusted binary checks (`internal/agent/exec_trust_unix.go`) and `PR_SET_NO_NEW_PRIVS` govern optional subprocesses (`syft`, `rpm`, `dpkg`) without forcing us to allowlist `/usr/bin` and every dynamic loader path for execution, while the kernel enforces every file read, directory listing, write, unlink, create, and (on ABI v3+) truncate.

Checking the kernel's Landlock ABI version takes one syscall before creating a ruleset:

```go
func probeLandlockABI() (int, error) {
    r1, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
    if errno != 0 {
        return 0, errno
    }
    return int(r1), nil
}
```

If the kernel returns `ENOSYS` (kernel older than 5.13) or `EOPNOTSUPP` (Landlock omitted from `lsm=` boot parameters), `--landlock=auto` logs a startup warning and keeps the in-process sensitive-path guard active. Under `--landlock=strict`, the agent fails closed with `ErrLandlockUnsupported`.

## Matching the packed 12-byte landlock_path_beneath_attr struct in Go

In `include/uapi/linux/landlock.h`, `struct landlock_path_beneath_attr` is declared packed:

```c
struct landlock_path_beneath_attr {
    __u64 allowed_access; // offset 0..7
    __s32 parent_fd;      // offset 8..11
} __attribute__((packed));
```

The kernel ABI expects 12 bytes, not 16. Go has no packed struct attribute, so the equivalent Go struct is 16 bytes because of trailing alignment padding:

```go
type landlockRulesetAttr struct {
    HandledAccessFS uint64
}

// On 64-bit targets, AllowedAccess is at offset 0 and ParentFD at offset 8
// (matching the kernel's packed 12-byte layout in native endianness).
type landlockPathBeneathAttr struct {
    AllowedAccess uint64
    ParentFD      int32
}
```

That layout still works cleanly on `amd64`, `arm64`, `ppc64le`, and big-endian `s390x` for four concrete reasons. `uint64` is 8-byte aligned (bytes 0..7) and `int32` is 4-byte aligned (bytes 8..11), so Go inserts zero internal padding between the two fields. Unlike `landlock_create_ruleset`, `landlock_add_rule` takes no `size` argument; the kernel calls `copy_from_user(&path_beneath_attr, rule_attr, sizeof(path_beneath_attr))`, reads strictly 12 bytes from offset 0..11, and never touches Go's trailing padding bytes at 12..15. Go stores both fields in native host endianness, matching little-endian targets and big-endian `s390x` alike. Finally, passing `unsafe.Sizeof(attr)` on `landlockRulesetAttr` to `landlock_create_ruleset` passes `8`, which matches `offsetofend(struct landlock_ruleset_attr, handled_access_fs)` across ABI v1 through v8.

On file descriptors, `rulesetFD` closes via `defer syscall.Close(rulesetFD)`, and every `O_PATH | O_CLOEXEC` descriptor opened inside `addLandlockPathRule` closes on return via `defer syscall.Close(fd)`. Peak open FDs during ruleset construction stays at 2.

## Confining every Go runtime thread with AllThreadsSyscall

Landlock attaches to the calling Linux thread (`task_struct`), not the whole process. By the time `main()` starts, the Go runtime has already spawned multiple OS threads (`sysmon`, GC workers, and runtime M threads). Calling `prctl(PR_SET_NO_NEW_PRIVS, 1)` and `landlock_restrict_self(rulesetFD, 0)` through plain `syscall.Syscall` confines only the current thread; any goroutine scheduled onto another M thread bypasses the ruleset completely.

Go 1.16+ exposes `syscall.AllThreadsSyscall` and `syscall.AllThreadsSyscall6` on Linux, which synchronize across every OS thread in the Go runtime using POSIX signals (`SIGSETXID` style) and run the syscall on each thread before returning:

```go
func setNoNewPrivsAllThreads() error {
    _, _, errno := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0)
    if errno != 0 {
        return errno
    }
    return nil
}

func restrictSelfAllThreads(rulesetFD int) error {
    _, _, errno := syscall.AllThreadsSyscall(sysLandlockRestrictSelf, uintptr(rulesetFD), 0, 0)
    if errno != 0 {
        return errno
    }
    return nil
}
```

### What breaks under CGO=1 and go test -race

In CGO-enabled Go binaries (including `go test -race ./...` on Linux), `syscall.AllThreadsSyscall` and `syscall.AllThreadsSyscall6` return `syscall.EOPNOTSUPP`. The Go runtime refuses to run signal-coordinated syscalls when arbitrary C pthreads might exist in the address space.

Production `karon-agent` builds always set `CGO_ENABLED=0`, so `AllThreadsSyscall` runs on every Linux host. Linux CI still runs `go test -race ./...` with CGO active, so we handle both cases directly:

In `ApplyLandlock` (`internal/agent/landlock_linux.go`), `isLandlockKernelUnavailable(err)` treats both `ENOSYS` and `EOPNOTSUPP` as unavailable across `probeLandlockABI`, `createLandlockRuleset`, `setNoNewPrivsAllThreads`, and `restrictSelfAllThreads`. Under `mode=auto`, a CGO build logs a warning telling the operator to use a `CGO_ENABLED=0` static build and falls back to the in-process sensitive-path guard. Strict mode (`mode=strict`) fails closed with `ErrLandlockUnsupported`.

`TestApplyLandlockLinuxSubprocess` (`internal/agent/landlock_test.go`) verifies both CGO degradation paths (`auto` and `strict`) during a `go test -race` run on Linux, then compiles an isolated `CGO_ENABLED=0` test binary in a subprocess to prove real kernel `EACCES` enforcement on every CI run.

## Blocking relative paths, symlink escapes, and recursive parent directories

Landlock rules on directories are recursive. Granting `LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR` on a parent directory grants read access to every file and subdirectory underneath it. During our internal QA audit (`docs/qa/v2.4-landlock-and-ui-badges-audit.md`), live Linux kernel exploit PoCs caught two bypass classes that any Landlock planner has to close.

### Relative paths and symlink resolution

Suppose the agent's working directory is `/etc/ssl` and an operator or misconfigured environment variable passes `--landlock-allow-read=..`. Naive string matching against `".."` misses `/etc`, opens an `O_PATH` descriptor on `/etc`, and exposes `/etc/shadow`.

We block that at every boundary. `isAbsolutePlanPath` rejects non-absolute paths in `BuildLandlockPlan`, `PrepareLandlockWriteDirs`, and `addLandlockPathRule`. Before opening any `O_PATH` descriptor, `addLandlockPathRule` resolves symlinks with `filepath.EvalSymlinks`, normalizes with `filepath.Abs`, and re-checks both `isAbsolutePlanPath` and `isLandlockPathDenied`:

```go
resolved, err := filepath.EvalSymlinks(cleanTarget)
if err != nil {
    if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
        return false, nil
    }
    return false, err
}
absResolved, err := filepath.Abs(resolved)
if err != nil {
    return false, err
}
cleanResolved := normalizeGuardPath(absResolved)
if !isAbsolutePlanPath(cleanResolved) || isLandlockPathDenied(cleanResolved) {
    log.Printf("[karon-agent] warning: refused symlink target %q -> %q in landlock allowlist", targetPath, cleanResolved)
    return false, nil
}
```

### Recursive sensitive directories and the /etc/ipsec.d trade-off

Denying `/home/alice/.aws/credentials` by filename does nothing if the allowlist accepts `/home/alice/.aws` as a directory rule, because the kernel applies the directory rule recursively down to `credentials`.

`isLandlockPathDenied` (`internal/agent/landlock_plan.go`) unconditionally rejects `/`, `/etc`, `/home`, `/root`, any path containing a `.aws`, `.kube`, `.ssh`, or `.gnupg` segment, and blanket `/etc/ssh` or `/etc/swanctl` (plus `<host_etc>/{ssh,swanctl}`) directory rules. Instead of allowing `/etc`, `safeEtcRelSubpaths` enumerates explicit subpaths: `os-release`, `ssl`, `pki`, `ca-certificates`, `resolv.conf`, `hosts`, `nsswitch.conf`, `passwd`, `ssh/sshd_config`, `ssh/sshd_config.d`, `swanctl/swanctl.conf`, `swanctl/conf.d`, `ipsec.conf`, `ipsec.d`, `systemd`, `nginx`, `apache2`, `httpd`, `haproxy`, and `karon`.

For OpenSSH host public keys, `addSafeSSHHostPubKeys` glob-expands existing `/etc/ssh/ssh_host_*_key.pub` files individually (capped at 16 files, each symlink-checked) without ever adding `/etc/ssh` as a directory rule. SSH private keys (`ssh_host_*_key`), `ipsec.secrets`, and `/etc/swanctl/private` stay unreachable in the kernel.

One honest gap remains in `safeEtcRelSubpaths`: `ipsec.d` is still granted as a directory rule rather than glob-expanded as `ipsec.d/*.conf`. Today, userspace `openSafeReadOnly`, `IsSensitivePathBlocked`, and `.conf` extension filtering block `/etc/ipsec.d/private`, and moving that check down to the Landlock kernel FD layer via `ipsec.d/*.conf` glob expansion is tracked as open issue `#5`.

On macOS, Windows, AIX, and Linux kernels older than 5.13, `internal/agent/sensitive_path.go` enforces the same deny rules in-process through `openSafeReadOnly`, checking raw path, `filepath.Abs`, and `filepath.EvalSymlinks` before calling `os.Open`. Every file reader across `sbom.go`, `languages.go`, `reachability_static.go`, `frontend.go`, and `deep_hardening.go` goes through `openSafeReadOnly`.

## Verification and benchmarks on Linux 7.0.14 (Landlock ABI v8)

We ran all kernel enforcement tests, exploit PoCs, fuzzers, and overhead benchmarks live on Linux `7.0.14-linuxkit` (`arm64`, Landlock ABI v8) inside Docker (`golang:1.26-bookworm`), with full logs recorded in `docs/qa/v2.4-landlock-and-ui-badges-audit.md` and `docs/qa/v2.4.0-audit.md`.

With `CGO_ENABLED=0`, all 13 Landlock and sensitive-path tests passed in `0.036s`. Running the CGO `-race` suite passed all 5 tests in `1.525s`, covering `auto` degradation, `strict` fail-closed `ErrLandlockUnsupported`, and the isolated static `CGO_ENABLED=0` subprocess check.

Three targeted checks verified kernel behavior directly on ABI v8:

- Passing `allow_read=[".."]` from `CWD=/etc/ssl` rejected `".."` with a warning, and `os.ReadFile("/etc/shadow")` failed with kernel `EACCES`.
- Supplying `allow_read=["<tmp>/.aws"]` rejected `.aws` with a warning, and `os.ReadFile("<tmp>/.aws/credentials")` failed with kernel `EACCES`.
- Under `--landlock=strict`, `exec.Command("/usr/bin/uname", "-r").Output()` returned `"7.0.14-linuxkit\n"`, confirming that omitting `LANDLOCK_ACCESS_FS_EXECUTE` keeps controlled subprocess execution working while filesystem isolation holds.

A full static binary smoke run (`/tmp/karon-agent --landlock=strict --once --dry-run`) discovered 209 OS SBOM components with zero write rules:

```text
[karon-agent] landlock LSM active (abi=v8 mode=strict read_rules=20 write_rules=0)
```

Overhead benchmarks and fuzzing stayed well inside the `< 10 MiB` budget:

| Benchmark or fuzzer | Measured result |
| --- | --- |
| `BenchmarkIsSensitivePathBlocked` | `146.4 ns/op`, `64 B/op`, `1 allocs/op` |
| `BenchmarkBuildLandlockPlan` | `13,448 ns/op`, `9,760 B/op`, `117 allocs/op` |
| `TestAgent500ProcessOverheadBudget` (`GOMAXPROCS(1)`) | `retained_heap_delta=0.00MB`, `total_alloc=1.19MB` (`1.23MB` post-refactor), `elapsed=22.52ms` |
| `FuzzIsSensitivePathBlocked` (5s) | `183,864` execs, `0` crashes |
| `FuzzBuildLandlockPlan` (5s) | `69,772` execs, `0` crashes |
| Cross-platform `CGO_ENABLED=0` builds | `7/7` targets (`linux/{amd64,arm64,s390x,ppc64le}`, `darwin/arm64`, `windows/amd64`, `aix/ppc64`) |

## Running a strict Landlock dry run

Build a static Linux binary and run a single strict dry run:

```bash
CGO_ENABLED=0 go build -o bin/karon-agent ./cmd/karon-agent
./bin/karon-agent --landlock=strict --once --dry-run

# Add a scoped extra read-only directory if workloads live outside default roots
./bin/karon-agent --landlock=strict --landlock-allow-read=/srv/custom-apps --once --dry-run
```

If you want to adapt the confinement code for your own Go daemon without pulling in CGO or third-party wrappers, the full Apache-2.0 implementation lives in 314 lines of [`internal/agent/landlock_linux.go`](https://github.com/karon-sh/karon/blob/main/internal/agent/landlock_linux.go) and 429 lines of [`internal/agent/landlock_plan.go`](https://github.com/karon-sh/karon/blob/main/internal/agent/landlock_plan.go).

- Repository: [https://github.com/karon-sh/karon](https://github.com/karon-sh/karon)
- Signed `v2.4.0` release: [https://github.com/karon-sh/karon/releases/tag/v2.4.0](https://github.com/karon-sh/karon/releases/tag/v2.4.0)
- Documentation: [https://karon.sh](https://karon.sh)
