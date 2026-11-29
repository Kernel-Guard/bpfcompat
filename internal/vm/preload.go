package vm

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
)

// PreloadModuleResult records one requested modprobe in the guest.
type PreloadModuleResult struct {
	Module string
	Loaded bool
	Detail string // modprobe error output when Loaded is false
}

// preloadModulesCommand renders the in-guest shell that modprobes each module
// and writes one "<module> ok" or "<module> fail <stderr>" line per module to
// outPath. Module names are validated at manifest/CLI load (plain module
// identifiers) and are quoted here as well. The line always exits 0: a module
// that is missing is a recorded result, not a transport failure.
func preloadModulesCommand(modules []string, outPath string) string {
	if len(modules) == 0 {
		return ""
	}
	quoted := make([]string, 0, len(modules))
	for _, m := range modules {
		quoted = append(quoted, shellQuote(m))
	}
	return fmt.Sprintf(
		`for m in %s; do if err=$(sudo modprobe -- "$m" 2>&1); then echo "$m ok"; else echo "$m fail $(printf '%%s' "$err" | tr '\n' ' ')"; fi; done > %s; exit 0`,
		strings.Join(quoted, " "),
		shellQuote(outPath),
	)
}

func parsePreloadModulesResult(out string) []PreloadModuleResult {
	var results []PreloadModuleResult
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, " ", 3)
		if len(fields) < 2 {
			continue
		}
		r := PreloadModuleResult{Module: fields[0], Loaded: fields[1] == "ok"}
		if !r.Loaded && len(fields) == 3 {
			r.Detail = strings.TrimSpace(fields[2])
		}
		results = append(results, r)
	}
	return results
}

func parseActiveLSMs(out string) []string {
	out = strings.TrimSpace(out)
	if out == "" {
		return nil
	}
	var lsms []string
	for _, name := range strings.Split(out, ",") {
		if name = strings.TrimSpace(name); name != "" {
			lsms = append(lsms, name)
		}
	}
	return lsms
}

// prepareGuestHooks runs before the validator or the user command: it records
// the guest's active LSM list (whether BPF LSM programs can take effect) and
// loads requested modules. Both are evidence, so failures become notes rather
// than infra errors; only a missing transport would surface later anyway.
func prepareGuestHooks(ctx context.Context, req ExecutionRequest, target sshTarget, vmRunDir, remoteRoot string, result *ExecutionResult) {
	if out, err := sshOutput(ctx, target, "cat /sys/kernel/security/lsm 2>/dev/null || true"); err == nil {
		result.ActiveLSMs = parseActiveLSMs(out)
	}

	cmd := preloadModulesCommand(req.PreloadModules, filepath.ToSlash(filepath.Join(remoteRoot, "out", "preload-modules.txt")))
	if cmd == "" {
		return
	}
	if err := sshRun(ctx, target, cmd); err != nil {
		result.Notes = append(result.Notes, fmt.Sprintf("preload modules: could not run modprobe in the guest: %v", err))
		return
	}
	remote := filepath.ToSlash(filepath.Join(remoteRoot, "out", "preload-modules.txt"))
	out, err := sshOutput(ctx, target, "cat "+shellQuote(remote))
	if err != nil {
		result.Notes = append(result.Notes, fmt.Sprintf("preload modules: could not read results: %v", err))
		return
	}
	result.PreloadModules = parsePreloadModulesResult(out)
}

// unsupportedPreloadNotes records that an executor without a guest shell did
// not load the requested modules, so a missing hook is not misread as absent
// from the kernel.
func unsupportedPreloadNotes(req ExecutionRequest, executor string) []string {
	if len(req.PreloadModules) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("preload modules not supported by the %s executor; not loaded: %s", executor, strings.Join(req.PreloadModules, ","))}
}
