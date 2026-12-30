//go:build !linux

package agent

import (
	"fmt"
	"log"
	"runtime"
)

// ApplyLandlock is a cross-platform no-op stub on non-Linux operating systems
// (darwin, windows, aix). Under mode="strict" it fails closed with
// ErrLandlockUnsupported; under mode="auto" or "off" it returns cleanly while
// the in-process sensitive-path guard remains active.
func ApplyLandlock(cfg *Config, opts LandlockOptions) (LandlockResult, error) {
	plan, err := BuildLandlockPlan(cfg, opts)
	if err != nil {
		return LandlockResult{}, err
	}
	for _, rejected := range plan.RejectedPaths {
		log.Printf("[karon-agent] warning: refused to add sensitive path %q to landlock allowlist", rejected)
	}

	switch plan.Mode {
	case LandlockModeOff:
		log.Printf("[karon-agent] warning: landlock LSM disabled by config (mode=off); in-process sensitive-path guard remains active")
		return LandlockResult{Mode: plan.Mode, Skipped: true, Reason: "disabled by config"}, nil
	case LandlockModeStrict:
		return LandlockResult{Mode: plan.Mode, Reason: "unsupported OS " + runtime.GOOS},
			fmt.Errorf("%w (GOOS=%s)", ErrLandlockUnsupported, runtime.GOOS)
	default:
		return LandlockResult{
			Mode:     plan.Mode,
			Degraded: true,
			Reason:   "non-linux OS " + runtime.GOOS + "; using in-process sensitive-path guard",
		}, nil
	}
}
