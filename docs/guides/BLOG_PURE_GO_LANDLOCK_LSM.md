---
title: "Self-Confining a Zero-CGO Go Security Agent with Linux Landlock LSM (AllThreadsSyscall)"
canonical_url: https://karon.sh
published: false
description: "How we implemented pure-Go, zero-dependency Linux Landlock LSM confinement for karon-agent using raw syscalls 444/445/446, packed 12-byte UAPI structs, AllThreadsSyscall, and symlink/relative-path escape defenses."
tags: go, linux, security, systems
---

# Self-Confining a Zero-CGO Go Security Agent with Linux Landlock LSM (AllThreadsSyscall)

When a security engineer evaluates a host discovery agent, the first objection is rarely about features. It is about blast radius: *"Your README says the agent is read-only and never touches secrets. How do I know the kernel will enforce that if a config file is misconfigured or a parser has a bug?"*

For [Karon](https://github.com/karon-sh/karon) (`karon-agent`), we had four hard constraints:

1. **Zero CGO (`CGO_ENABLED=0`)** across `linux/amd64`, `linux/arm64`, `linux/s390x`, and `linux/ppc64le` (plus non-Linux builds for macOS, Windows, and AIX).
2. **Zero new Go dependencies** (`go.mod` stays untouched; no external Landlock wrapper library).
3. **Strict `< 10 MiB` RAM budget** under `GOMAXPROCS(1)`.
4. **Zero filesystem write rights by default**, granting bounded write access only to explicitly configured `spool_dir` or `enroll_dir` directories, while kernel-blocking `/home`, `/root`, `/etc/shadow`, `.ssh`, `.aws`, `.kube`, and IPsec/SSH private keys.

Linux 5.13+ gives us the exact primitive for this: **Landlock LSM**, an unprivileged, stackable, path-based Mandatory Access Control (MAC) mechanism that a process can install on itself at startup and never revoke.

Implementing it directly in pure Go turned out to have four subtle kernel and Go runtime traps. This post walks through the exact implementation in `internal/agent/landlock_linux.go` and `internal/agent/landlock_plan.go`, plus the real Linux 7.0.14 (Landlock ABI v8) verification results.

---

## 1. Raw Syscall Numbers and UAPI Constants Across 4 Architectures

Landlock exposes only three syscalls. Because Landlock merged in Linux 5.13 using the unified asm-generic syscall table, all three syscall numbers and the `O_PATH` open flag are identical across `amd64`, `arm64`, `s390x`, and `ppc64le`:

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

One intentional design decision in `landlockHandledAccessFS(abiVersion int)`: we **omit `LANDLOCK_ACCESS_FS_EXECUTE`** from `HandledAccessFS`. In Landlock, any bit present in `HandledAccessFS` is denied globally unless explicitly re-granted by a rule. Omitting `EXECUTE` lets `karon-agent`'s existing trusted binary verification (`exec_trust_unix.go`) and `PR_SET_NO_NEW_PRIVS` govern optional subprocesses (such as `syft`, `rpm`, or `dpkg`) while locking down every file read, directory listing, write, unlink, create, and truncate (on ABI v3+) in the kernel.

Probing the running kernel's ABI version takes a single syscall before creating a ruleset:

```go
func probeLandlockABI() (int, error) {
    r1, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
    if errno != 0 {
        return 0, errno
    }
    return int(r1), nil
}
```

If the kernel returns `ENOSYS` (kernel `< 5.13`) or `EOPNOTSUPP` (Landlock disabled in `lsm=` boot parameters), `--landlock=auto` degrades with a startup warning while keeping the in-process sensitive-path guard active, and `--landlock=strict` fails closed with `ErrLandlockUnsupported`.

---

## 2. The Packed 12-Byte `landlock_path_beneath_attr` Struct Layout

In `include/uapi/linux/landlock.h`, `struct landlock_path_beneath_attr` is declared with `__attribute__((packed))`:

```c
struct landlock_path_beneath_attr {
    __u64 allowed_access; // offset 0..7
    __s32 parent_fd;      // offset 8..11
} __attribute__((packed));
```

Its kernel ABI size is **12 bytes**, not 16. In Go, structs cannot be marked packed, so an equivalent Go struct is 16 bytes due to trailing alignment padding:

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

Why does this work safely across `amd64`, `arm64`, `ppc64le`, and big-endian `s390x`?

1. `uint64` is 8-byte aligned (offset `0..7`) and `int32` is 4-byte aligned (offset `8..11`), so Go inserts **zero internal padding** between the two fields.
2. Unlike `landlock_create_ruleset`, `landlock_add_rule` does not take a `size` argument; the kernel's `copy_from_user(&path_beneath_attr, rule_attr, sizeof(path_beneath_attr))` copies strictly 12 bytes from offset `0..11` and never touches Go's trailing padding bytes (`12..15`).
3. Because Go stores both fields in native host endianness, it matches the kernel on both little-endian (`amd64`, `arm64`, `ppc64le`) and big-endian (`s390x`).
4. For `landlock_create_ruleset`, passing `unsafe.Sizeof(attr)` on `landlockRulesetAttr` passes `8`, which matches `offsetofend(struct landlock_ruleset_attr, handled_access_fs)` for ABI v1 through v8 forward compatibility.

For FD hygiene, `rulesetFD` is closed via `defer syscall.Close(rulesetFD)`, and every `O_PATH | O_CLOEXEC` descriptor opened inside `addLandlockPathRule` is closed immediately on return via `defer syscall.Close(fd)`. Peak open FDs during ruleset construction is 2.

---

## 3. Trap #1: `syscall.Syscall` Only Confines One OS Thread (`AllThreadsSyscall` vs `CGO=1`)

Landlock applies to the calling Linux thread (`task_struct`), not the whole process. Before `main()` even runs, the Go runtime has already started multiple OS threads (`sysmon`, GC workers, runtime M threads).

If you call `prctl(PR_SET_NO_NEW_PRIVS, 1)` and `landlock_restrict_self(rulesetFD, 0)` through plain `syscall.Syscall`, only the current OS thread is confined. Any goroutine scheduled onto another M thread bypasses Landlock completely.

Go 1.16+ solves this on Linux with `syscall.AllThreadsSyscall` and `syscall.AllThreadsSyscall6`, which coordinate across every OS thread in the Go runtime via POSIX signals (`SIGSETXID` style synchronization) and execute the syscall on each thread before returning:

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

### The `CGO=1` (`EOPNOTSUPP`) Subtlety

Here is the trap that bites people on Linux CI: **in CGO-enabled Go binaries (including `go test -race ./...`), `syscall.AllThreadsSyscall` and `syscall.AllThreadsSyscall6` return `syscall.EOPNOTSUPP`**, because the Go runtime cannot safely coordinate syscalls across arbitrary C-created pthreads.

In production, `karon-agent` is always built with `CGO_ENABLED=0`, so `AllThreadsSyscall` works on every Linux host. During `go test -race ./...` on Linux, however, CGO is enabled by the race detector.

We handle this in two places:

1. **In `ApplyLandlock` (`internal/agent/landlock_linux.go`):** `isLandlockKernelUnavailable(err)` checks both `ENOSYS` and `EOPNOTSUPP` across `probeLandlockABI`, `createLandlockRuleset`, `setNoNewPrivsAllThreads`, and `restrictSelfAllThreads`. Under `mode=auto`, a CGO build logs a clear warning telling the operator to use a `CGO_ENABLED=0` static build and continues with the in-process sensitive-path guard. Under `mode=strict`, it fails closed with `ErrLandlockUnsupported`.
2. **In `TestApplyLandlockLinuxSubprocess` (`internal/agent/landlock_test.go`):** When `go test -race` runs on Linux, the test verifies graceful CGO degradation in `auto`/`strict` modes **and** compiles an isolated `CGO_ENABLED=0` test binary in a subprocess to prove real Linux kernel `EACCES` enforcement on every CI run.

---

## 4. Trap #2: Relative Paths, Symlink Escapes, and Recursive Directory Rules

Landlock rules are **recursive** on directories: granting `LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR` on a parent directory grants read access to every file and subdirectory beneath it.

During our internal security QA audit (`docs/qa/v2.4-landlock-and-ui-badges-audit.md`), live Linux kernel exploit PoCs exposed two classes of bypasses that every Landlock planner must close:

### A. Relative-Path Traversal (`..`, `../..`, `shadow`)

If an operator (or misconfigured env var) passes `--landlock-allow-read=..` when the agent's working directory is `/etc/ssl`, naive string matching on `".."` misses `/etc` and opens an `O_PATH` FD on `/etc`, exposing `/etc/shadow`.

Our fix enforces absolute path validation at every boundary:

- `isAbsolutePlanPath` rejects every non-absolute path in `BuildLandlockPlan`, `PrepareLandlockWriteDirs`, and `addLandlockPathRule`.
- Before opening any `O_PATH` descriptor, `addLandlockPathRule` resolves symlinks with `filepath.EvalSymlinks`, normalizes with `filepath.Abs`, and re-validates both `isAbsolutePlanPath` and `isLandlockPathDenied`:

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

### B. Recursive Sensitive Parent Directories (`.aws`, `.kube`, `.ssh`, `/etc/ssh`, `/etc/swanctl`)

Blocking `/home/alice/.aws/credentials` by filename is not enough if an allowlist rule accepts `/home/alice/.aws` as a directory. Because Landlock directory rules apply recursively, allowing `.aws` allows `.aws/credentials`.

Similarly, to audit OpenSSH and strongSwan configurations without exposing private keys:

- `isLandlockPathDenied` (`internal/agent/landlock_plan.go`) unconditionally rejects `/`, `/etc`, `/home`, `/root`, any path containing a `.aws`, `.kube`, `.ssh`, or `.gnupg` segment, and `/etc/ssh` or `/etc/swanctl` (and `<host_etc>/{ssh,swanctl}`) as directory rules.
- Instead of blanket `/etc`, `safeEtcRelSubpaths` enumerates explicit safe subpaths (`os-release`, `ssl`, `pki`, `ca-certificates`, `resolv.conf`, `hosts`, `nsswitch.conf`, `passwd`, `ssh/sshd_config`, `ssh/sshd_config.d`, `swanctl/swanctl.conf`, `swanctl/conf.d`, `ipsec.conf`, `ipsec.d`, `systemd`, `nginx`, `apache2`, `httpd`, `haproxy`, `karon`).
- For SSH host public keys, `addSafeSSHHostPubKeys` glob-expands existing `/etc/ssh/ssh_host_*_key.pub` files individually (capped at 16 files, symlink-checked) without ever opening `/etc/ssh` as a directory rule. Private keys (`ssh_host_*_key`, `ipsec.secrets`, `/etc/swanctl/private`) remain unreachable in the kernel.

On macOS, Windows, and AIX (or kernels older than 5.13), `internal/agent/sensitive_path.go` backs up the exact same deny rules in-process via `openSafeReadOnly`, which validates raw path, `filepath.Abs`, and `filepath.EvalSymlinks` before calling `os.Open`. Every file reader across `sbom.go`, `languages.go`, `reachability_static.go`, `frontend.go`, and `deep_hardening.go` goes through `openSafeReadOnly`.

---

## 5. Live Linux 7.0.14 (Landlock ABI v8) Proof and Overhead Benchmarks

All enforcement tests, exploit PoCs, fuzzers, and overhead benchmarks were executed live on Linux `7.0.14-linuxkit` (`arm64`, Landlock ABI v8) in Docker (`golang:1.26-bookworm`) and recorded in `docs/qa/v2.4-landlock-and-ui-badges-audit.md` and `docs/qa/v2.4.0-audit.md`:

### Live Kernel `EACCES` Verification (`CGO_ENABLED=0`, Landlock ABI v8)

- **Static zero-CGO agent test suite:** `13/13` Landlock and sensitive-path tests passed in `0.036s`.
- **CGO + `-race` Linux test suite:** `5/5` tests passed in `1.525s` (verifying graceful `auto` degradation, `strict` fail-closed `ErrLandlockUnsupported`, and static `CGO_ENABLED=0` subprocess kernel `EACCES`).
- **Relative traversal PoC (`CWD=/etc/ssl`, `allow_read=[".."]`):** `".."` rejected with warning; `os.ReadFile("/etc/shadow")` failed with kernel **`EACCES`**.
- **Credential parent-dir PoC (`allow_read=["<tmp>/.aws"]`):** `.aws` directory rejected with warning; `os.ReadFile("<tmp>/.aws/credentials")` failed with kernel **`EACCES`**.
- **Subprocess execution check (`--landlock=strict`):** `exec.Command("/usr/bin/uname", "-r").Output()` succeeded (`"7.0.14-linuxkit\n"`), confirming omitted `LANDLOCK_ACCESS_FS_EXECUTE` preserves controlled subprocess execution while filesystem isolation holds.
- **Full static binary smoke run (`/tmp/karon-agent --landlock=strict --once --dry-run`):**

```text
[karon-agent] landlock LSM active (abi=v8 mode=strict read_rules=20 write_rules=0)
```

Discovered 209 OS SBOM components with zero write rules.

### Performance, Fuzzing, and `< 10 MiB` RAM Budget

| Benchmark / Fuzzer | Measured Result |
| --- | --- |
| `BenchmarkIsSensitivePathBlocked` | `146.4 ns/op`, `64 B/op`, `1 allocs/op` |
| `BenchmarkBuildLandlockPlan` | `13,448 ns/op`, `9,760 B/op`, `117 allocs/op` |
| `TestAgent500ProcessOverheadBudget` (`GOMAXPROCS(1)`) | `retained_heap_delta=0.00MB`, `total_alloc=1.19MB` (`1.23MB` post-refactor), `elapsed=22.52ms` |
| `FuzzIsSensitivePathBlocked` (5s) | `183,864` execs, `0` crashes |
| `FuzzBuildLandlockPlan` (5s) | `69,772` execs, `0` crashes |
| Cross-platform `CGO_ENABLED=0` builds | `7/7` targets (`linux/{amd64,arm64,s390x,ppc64le}`, `darwin/arm64`, `windows/amd64`, `aix/ppc64`) |

---

## Try It Yourself

```bash
# Build a static zero-CGO Linux binary and run a strict Landlock dry run
CGO_ENABLED=0 go build -o bin/karon-agent ./cmd/karon-agent
./bin/karon-agent --landlock=strict --once --dry-run

# Add a scoped extra read-only directory if your workloads live outside default roots
./bin/karon-agent --landlock=strict --landlock-allow-read=/srv/custom-apps --once --dry-run
```

If you are building a Go daemon on Linux and want kernel-enforced filesystem confinement without pulling in CGO or external dependencies, the full implementation is ~314 lines in [`internal/agent/landlock_linux.go`](https://github.com/karon-sh/karon/blob/main/internal/agent/landlock_linux.go) and ~429 lines in [`internal/agent/landlock_plan.go`](https://github.com/karon-sh/karon/blob/main/internal/agent/landlock_plan.go), Apache-2.0 licensed.

- **Repository:** [https://github.com/karon-sh/karon](https://github.com/karon-sh/karon)
- **Signed Releases:** [https://github.com/karon-sh/karon/releases/tag/v2.4.0](https://github.com/karon-sh/karon/releases/tag/v2.4.0)
- **Documentation:** [https://karon.sh](https://karon.sh)
