//go:build linux

package agent

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// Linux Landlock LSM syscall numbers (asm-generic across amd64, arm64, s390x, ppc64le)
// and prctl/open flags from include/uapi/linux/landlock.h and fcntl.h.
const (
	sysLandlockCreateRuleset uintptr = 444
	sysLandlockAddRule       uintptr = 445
	sysLandlockRestrictSelf  uintptr = 446

	prSetNoNewPrivs uintptr = 38
	linuxOPath      int     = 0x200000 // 010000000 on amd64, arm64, s390x, ppc64le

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

// landlockRulesetAttr mirrors struct landlock_ruleset_attr (ABI v1+).
type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

// landlockPathBeneathAttr mirrors struct landlock_path_beneath_attr.
// On 64-bit targets, AllowedAccess is at offset 0 and ParentFD at offset 8
// (matching the kernel's packed 12-byte layout in native endianness).
type landlockPathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
}

// ApplyLandlock installs a Linux Landlock LSM ruleset restricting karon-agent's
// filesystem access to minimal read-only roots and explicitly configured write
// directories (spool_dir / enroll_dir).
func ApplyLandlock(cfg *Config, opts LandlockOptions) (LandlockResult, error) {
	plan, err := BuildLandlockPlan(cfg, opts)
	if err != nil {
		return LandlockResult{}, err
	}
	for _, rejected := range plan.RejectedPaths {
		log.Printf("[karon-agent] warning: refused to add sensitive path %q to landlock allowlist", rejected)
	}

	if plan.Mode == LandlockModeOff {
		log.Printf("[karon-agent] warning: landlock LSM disabled by config (mode=off); in-process sensitive-path guard remains active")
		return LandlockResult{Mode: plan.Mode, Skipped: true, Reason: "disabled by config"}, nil
	}

	abiVersion, err := probeLandlockABI()
	if err != nil {
		if isLandlockKernelUnavailable(err) {
			if plan.Mode == LandlockModeStrict {
				return LandlockResult{Mode: plan.Mode, Reason: err.Error()}, fmt.Errorf("%w: %v", ErrLandlockUnsupported, err)
			}
			log.Printf("[karon-agent] warning: landlock unavailable on kernel (%v); continuing with in-process sensitive-path guard", err)
			return LandlockResult{Mode: plan.Mode, Degraded: true, Reason: err.Error()}, nil
		}
		return LandlockResult{Mode: plan.Mode, Reason: err.Error()}, fmt.Errorf("probe landlock ABI: %w", err)
	}

	handled := landlockHandledAccessFS(abiVersion)
	rulesetFD, err := createLandlockRuleset(handled)
	if err != nil {
		if isLandlockKernelUnavailable(err) {
			if plan.Mode == LandlockModeStrict {
				return LandlockResult{Mode: plan.Mode, ABIVersion: abiVersion, Reason: err.Error()},
					fmt.Errorf("%w: landlock_create_ruleset: %v", ErrLandlockUnsupported, err)
			}
			log.Printf("[karon-agent] warning: landlock ruleset creation unavailable (%v); continuing with in-process sensitive-path guard", err)
			return LandlockResult{Mode: plan.Mode, Degraded: true, Reason: err.Error()}, nil
		}
		return LandlockResult{Mode: plan.Mode, Reason: err.Error()}, fmt.Errorf("landlock_create_ruleset: %w", err)
	}
	defer syscall.Close(rulesetFD)

	roFileRights := landlockAccessFSReadFile
	roDirRights := landlockAccessFSReadFile | landlockAccessFSReadDir
	rwDirRights := landlockReadWriteDirRights(abiVersion)

	readRules := 0
	for _, p := range plan.ReadOnlyPaths {
		added, addErr := addLandlockPathRule(rulesetFD, p, roFileRights, roDirRights, false)
		if addErr != nil {
			log.Printf("[karon-agent] warning: skipping landlock read rule %q: %v", p, addErr)
			continue
		}
		if added {
			readRules++
		}
	}

	writeRules := 0
	for _, dir := range plan.ReadWriteDirs {
		added, addErr := addLandlockPathRule(rulesetFD, dir, 0, rwDirRights, true)
		if addErr != nil {
			if plan.Mode == LandlockModeStrict {
				return LandlockResult{Mode: plan.Mode, ABIVersion: abiVersion}, fmt.Errorf("add landlock write rule %q: %w", dir, addErr)
			}
			log.Printf("[karon-agent] warning: skipping landlock write rule %q: %v", dir, addErr)
			continue
		}
		if added {
			writeRules++
		}
	}

	if err := setNoNewPrivsAllThreads(); err != nil {
		if isLandlockKernelUnavailable(err) {
			if plan.Mode == LandlockModeStrict {
				return LandlockResult{Mode: plan.Mode, ABIVersion: abiVersion, Reason: err.Error()},
					fmt.Errorf("%w: prctl(PR_SET_NO_NEW_PRIVS): %v (build with CGO_ENABLED=0 for full AllThreadsSyscall Landlock support)", ErrLandlockUnsupported, err)
			}
			log.Printf("[karon-agent] warning: landlock unavailable on this runtime (prctl PR_SET_NO_NEW_PRIVS: %v; ensure CGO_ENABLED=0 static build on Linux); continuing with in-process sensitive-path guard", err)
			return LandlockResult{Mode: plan.Mode, ABIVersion: abiVersion, Degraded: true, Reason: err.Error()}, nil
		}
		return LandlockResult{Mode: plan.Mode, ABIVersion: abiVersion}, fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	if err := restrictSelfAllThreads(rulesetFD); err != nil {
		if isLandlockKernelUnavailable(err) {
			if plan.Mode == LandlockModeStrict {
				return LandlockResult{Mode: plan.Mode, ABIVersion: abiVersion, Reason: err.Error()},
					fmt.Errorf("%w: landlock_restrict_self: %v (build with CGO_ENABLED=0 for full AllThreadsSyscall Landlock support)", ErrLandlockUnsupported, err)
			}
			log.Printf("[karon-agent] warning: landlock_restrict_self unavailable (%v; ensure CGO_ENABLED=0 static build on Linux); continuing with in-process sensitive-path guard", err)
			return LandlockResult{Mode: plan.Mode, ABIVersion: abiVersion, Degraded: true, Reason: err.Error()}, nil
		}
		return LandlockResult{Mode: plan.Mode, ABIVersion: abiVersion}, fmt.Errorf("landlock_restrict_self: %w", err)
	}

	log.Printf("[karon-agent] landlock LSM active (abi=v%d mode=%s read_rules=%d write_rules=%d)",
		abiVersion, plan.Mode, readRules, writeRules)
	return LandlockResult{
		Mode:       plan.Mode,
		Active:     true,
		ABIVersion: abiVersion,
		ReadRules:  readRules,
		WriteRules: writeRules,
	}, nil
}

// landlockHandledAccessFS returns the handled filesystem bitmask for the kernel ABI.
// LANDLOCK_ACCESS_FS_EXECUTE is intentionally omitted so exec_trust_unix.go and
// PR_SET_NO_NEW_PRIVS govern subprocess trust without breaking syft/rpm/dpkg/sshd -T.
func landlockHandledAccessFS(abiVersion int) uint64 {
	handled := landlockAccessFSReadFile |
		landlockAccessFSReadDir |
		landlockAccessFSWriteFile |
		landlockAccessFSRemoveDir |
		landlockAccessFSRemoveFile |
		landlockAccessFSMakeChar |
		landlockAccessFSMakeDir |
		landlockAccessFSMakeReg |
		landlockAccessFSMakeSock |
		landlockAccessFSMakeFifo |
		landlockAccessFSMakeBlock |
		landlockAccessFSMakeSym
	if abiVersion >= 3 {
		handled |= landlockAccessFSTruncate
	}
	return handled
}

func landlockReadWriteDirRights(abiVersion int) uint64 {
	rights := landlockAccessFSReadFile |
		landlockAccessFSReadDir |
		landlockAccessFSWriteFile |
		landlockAccessFSMakeReg |
		landlockAccessFSMakeDir |
		landlockAccessFSRemoveFile |
		landlockAccessFSRemoveDir
	if abiVersion >= 3 {
		rights |= landlockAccessFSTruncate
	}
	return rights
}

func isLandlockKernelUnavailable(err error) bool {
	return errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EOPNOTSUPP)
}

func probeLandlockABI() (int, error) {
	r1, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0, errno
	}
	return int(r1), nil
}

func createLandlockRuleset(handledAccessFS uint64) (int, error) {
	attr := landlockRulesetAttr{HandledAccessFS: handledAccessFS}
	r1, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return -1, errno
	}
	return int(r1), nil
}

func addLandlockPathRule(rulesetFD int, targetPath string, fileRights, dirRights uint64, requireDir bool) (bool, error) {
	cleanTarget := normalizeGuardPath(targetPath)
	if !isAbsolutePlanPath(cleanTarget) || isLandlockPathDenied(cleanTarget) {
		log.Printf("[karon-agent] warning: refused non-absolute or denied path %q in landlock allowlist", targetPath)
		return false, nil
	}

	// Resolve symlinks first to block symlink escapes into denied roots (/etc, /etc/shadow, /home, /root).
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

	fd, err := syscall.Open(cleanResolved, linuxOPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
			return false, nil
		}
		return false, err
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false, err
	}
	isDir := (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR
	if requireDir && !isDir {
		return false, fmt.Errorf("expected directory for write rule: %s", resolved)
	}

	allowed := fileRights
	if isDir {
		allowed = dirRights
	}
	if allowed == 0 {
		return false, nil
	}

	attr := landlockPathBeneathAttr{
		AllowedAccess: allowed,
		ParentFD:      int32(fd),
	}
	_, _, errno := syscall.Syscall6(
		sysLandlockAddRule,
		uintptr(rulesetFD),
		landlockRulePathBeneath,
		uintptr(unsafe.Pointer(&attr)),
		0,
		0,
		0,
	)
	if errno != 0 {
		return false, errno
	}
	return true, nil
}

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
