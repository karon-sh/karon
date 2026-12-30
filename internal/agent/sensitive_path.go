package agent

import (
	"errors"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"
)

// ErrSensitivePathBlocked is returned when an in-process agent reader refuses
// to open a sensitive credential or secret file.
var ErrSensitivePathBlocked = errors.New("sensitive credential path blocked by read-only guard")

// IsSensitivePathBlocked reports whether path points to a sensitive credential,
// private key, dotenv secret, or system shadow/sudoers file that karon-agent
// must never read on any operating system.
func IsSensitivePathBlocked(rawPath string) bool {
	cleaned := normalizeGuardPath(rawPath)
	if cleaned == "" || cleaned == "." || cleaned == "/" {
		return false
	}

	lower := strings.ToLower(cleaned)
	base := pathpkg.Base(lower)

	// Block all .env and .env.* files (e.g. .env, .env.local, .env.production).
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}

	// Block SSH private key filenames anywhere on disk.
	switch base {
	case "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "id_ed25519_sk", "id_ecdsa_sk":
		return true
	}

	segs := splitNonEmptyPathSegments(lower)
	if len(segs) == 0 {
		return false
	}

	// Block anything inside or equal to .ssh or .gnupg directories.
	// Note: /etc/ssh/sshd_config uses "ssh" (not ".ssh") and remains allowed.
	for _, seg := range segs {
		if seg == ".ssh" || seg == ".gnupg" {
			return true
		}
	}

	// Block cloud credential files and Unix shadow/sudoer files (including host-mounted /host/etc/...).
	if hasAdjacentSegments(segs, ".aws", "credentials") ||
		hasAdjacentSegments(segs, ".kube", "config") ||
		hasAdjacentSegments(segs, "etc", "shadow") ||
		hasAdjacentSegments(segs, "etc", "shadow-") ||
		hasAdjacentSegments(segs, "etc", "gshadow") ||
		hasAdjacentSegments(segs, "etc", "gshadow-") ||
		hasAdjacentSegments(segs, "etc", "sudoers") ||
		hasAdjacentSegments(segs, "etc", "sudoers.d") {
		return true
	}

	return false
}

// openSafeReadOnly opens path for read-only inspection after verifying neither
// the requested path, its absolute path, nor its resolved symlink target is
// blocked by the cross-platform sensitive-path guard.
func openSafeReadOnly(path string) (*os.File, error) {
	if IsSensitivePathBlocked(path) {
		return nil, ErrSensitivePathBlocked
	}
	evalTarget := path
	if absPath, err := filepath.Abs(path); err == nil {
		if IsSensitivePathBlocked(absPath) {
			return nil, ErrSensitivePathBlocked
		}
		evalTarget = absPath
	}
	if resolved, err := filepath.EvalSymlinks(evalTarget); err == nil {
		if IsSensitivePathBlocked(resolved) {
			return nil, ErrSensitivePathBlocked
		}
		if absResolved, aerr := filepath.Abs(resolved); aerr == nil && IsSensitivePathBlocked(absResolved) {
			return nil, ErrSensitivePathBlocked
		}
	}
	return os.Open(path)
}

func normalizeGuardPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	return pathpkg.Clean(slashed)
}

func splitNonEmptyPathSegments(cleanSlashPath string) []string {
	parts := strings.Split(cleanSlashPath, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" && part != "." {
			out = append(out, part)
		}
	}
	return out
}

func hasAdjacentSegments(segs []string, first, second string) bool {
	for i := 0; i+1 < len(segs); i++ {
		if segs[i] == first && segs[i+1] == second {
			return true
		}
	}
	return false
}
