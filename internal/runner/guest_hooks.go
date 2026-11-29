package runner

import (
	"fmt"
	"strings"

	"github.com/kernel-guard/bpfcompat/internal/manifest"
	"github.com/kernel-guard/bpfcompat/internal/vm"
)

// mergeGuestHooks combines the manifest's opt-in LSM attach and module preload
// with the CLI flags. Either source can enable LSM attach; modules are the
// manifest's followed by the CLI's, deduplicated. Defaults stay off, so runs
// that set neither behave exactly as before.
func mergeGuestHooks(tuning validatorTuning, cfg Config) (validatorTuning, error) {
	if err := manifest.ValidatePreloadModules(cfg.PreloadModules); err != nil {
		return tuning, fmt.Errorf("--preload-modules: %w", err)
	}
	tuning.attachLSM = tuning.attachLSM || cfg.AttachLSM
	seen := make(map[string]struct{}, len(tuning.preloadModules)+len(cfg.PreloadModules))
	merged := make([]string, 0, len(tuning.preloadModules)+len(cfg.PreloadModules))
	for _, m := range append(append([]string{}, tuning.preloadModules...), cfg.PreloadModules...) {
		if _, ok := seen[m]; ok {
			continue
		}
		seen[m] = struct{}{}
		merged = append(merged, m)
	}
	tuning.preloadModules = merged
	return tuning, nil
}

// guestHookNotes reports the guest's active LSMs and each module preload, and
// warns when the artifact has lsm/ programs but BPF LSM is not active: such a
// program loads (and can attach) yet never runs on that kernel.
func guestHookNotes(res vm.ExecutionResult, sections []string) []string {
	var notes []string
	if len(res.ActiveLSMs) > 0 {
		notes = append(notes, "active LSMs: "+strings.Join(res.ActiveLSMs, ","))
		if hasLSMSection(sections) && !containsString(res.ActiveLSMs, "bpf") {
			notes = append(notes, "warning: BPF LSM is not active on this kernel (\"bpf\" missing from /sys/kernel/security/lsm); lsm/ programs load but never run here")
		}
	}
	for _, p := range res.PreloadModules {
		if p.Loaded {
			notes = append(notes, fmt.Sprintf("preload module %s: loaded", p.Module))
			continue
		}
		notes = append(notes, fmt.Sprintf("preload module %s: not loaded (%s)", p.Module, p.Detail))
	}
	return notes
}

func hasLSMSection(sections []string) bool {
	for _, s := range sections {
		if strings.HasPrefix(s, "lsm/") || strings.HasPrefix(s, "lsm.s/") {
			return true
		}
	}
	return false
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
