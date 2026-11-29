package vm

import (
	"strings"
	"testing"
)

func TestValidatorTuningArgsAttachLSMOptIn(t *testing.T) {
	if got := validatorTuningArgs(ExecutionRequest{}); strings.Contains(got, "--attach-lsm") {
		t.Fatalf("default request must not attach LSM programs: %q", got)
	}
	if got := validatorTuningArgs(ExecutionRequest{AttachLSM: true}); !strings.Contains(got, " --attach-lsm") {
		t.Fatalf("AttachLSM must pass --attach-lsm: %q", got)
	}
}

func TestPreloadModulesCommand(t *testing.T) {
	if got := preloadModulesCommand(nil, "/tmp/x/out/preload-modules.txt"); got != "" {
		t.Fatalf("no modules must produce no command, got %q", got)
	}
	got := preloadModulesCommand([]string{"e1000", "sch_netem"}, "/tmp/x/out/preload-modules.txt")
	for _, want := range []string{
		"sudo modprobe -- \"$m\"",
		"for m in 'e1000' 'sch_netem'; do",
		"> '/tmp/x/out/preload-modules.txt'",
		"exit 0",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("command missing %q:\n%s", want, got)
		}
	}
}

func TestParsePreloadModulesResult(t *testing.T) {
	out := "e1000 ok\nsch_netem fail modprobe: FATAL: Module sch_netem not found in directory /lib/modules/6.4.0\n\n"
	got := parsePreloadModulesResult(out)
	if len(got) != 2 {
		t.Fatalf("expected 2 results, got %+v", got)
	}
	if got[0].Module != "e1000" || !got[0].Loaded || got[0].Detail != "" {
		t.Fatalf("unexpected first result: %+v", got[0])
	}
	if got[1].Module != "sch_netem" || got[1].Loaded || !strings.Contains(got[1].Detail, "not found") {
		t.Fatalf("unexpected second result: %+v", got[1])
	}
}

func TestParseActiveLSMs(t *testing.T) {
	got := parseActiveLSMs(" lockdown,capability,yama,selinux,bpf\n")
	if strings.Join(got, ",") != "lockdown,capability,yama,selinux,bpf" {
		t.Fatalf("unexpected LSMs %q", got)
	}
	if got := parseActiveLSMs(""); got != nil {
		t.Fatalf("empty output must be nil, got %q", got)
	}
}

func TestUnsupportedPreloadNotes(t *testing.T) {
	if got := unsupportedPreloadNotes(ExecutionRequest{}, "firecracker"); got != nil {
		t.Fatalf("no modules, no note: %q", got)
	}
	got := unsupportedPreloadNotes(ExecutionRequest{PreloadModules: []string{"e1000"}}, "firecracker")
	if len(got) != 1 || !strings.Contains(got[0], "not loaded: e1000") {
		t.Fatalf("unexpected note %q", got)
	}
}
