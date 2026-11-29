package runner

import (
	"strings"
	"testing"

	"github.com/kernel-guard/bpfcompat/internal/manifest"
	"github.com/kernel-guard/bpfcompat/internal/vm"
)

func TestMergeGuestHooksCLIAndManifest(t *testing.T) {
	tuning := validatorTuningFromManifest(manifest.Manifest{AttachLSM: false, PreloadModules: []string{"e1000"}})
	got, err := mergeGuestHooks(tuning, Config{AttachLSM: true, PreloadModules: []string{"sch_netem", "e1000"}})
	if err != nil {
		t.Fatal(err)
	}
	if !got.attachLSM {
		t.Fatal("CLI --attach-lsm must enable LSM attach")
	}
	if strings.Join(got.preloadModules, ",") != "e1000,sch_netem" {
		t.Fatalf("expected manifest then CLI modules, deduplicated: %q", got.preloadModules)
	}
	if _, err := mergeGuestHooks(validatorTuning{}, Config{PreloadModules: []string{"x;reboot"}}); err == nil {
		t.Fatal("CLI module names must be validated")
	}
	plain, err := mergeGuestHooks(validatorTuning{}, Config{})
	if err != nil || plain.attachLSM || len(plain.preloadModules) != 0 {
		t.Fatalf("defaults must stay off: %+v err=%v", plain, err)
	}
}

func TestGuestHookNotes(t *testing.T) {
	res := vm.ExecutionResult{
		ActiveLSMs: []string{"lockdown", "capability", "yama", "apparmor", "tomoyo"},
		PreloadModules: []vm.PreloadModuleResult{
			{Module: "algif_aead", Loaded: true},
			{Module: "e1000", Loaded: false, Detail: "modprobe: FATAL: Module e1000 not found"},
		},
	}
	notes := strings.Join(guestHookNotes(res, []string{"lsm/socket_sendmsg", "fexit/aead_recvmsg"}), "\n")
	for _, want := range []string{
		"active LSMs: lockdown,capability,yama,apparmor,tomoyo",
		"BPF LSM is not active",
		"preload module algif_aead: loaded",
		"preload module e1000: not loaded (modprobe: FATAL: Module e1000 not found)",
	} {
		if !strings.Contains(notes, want) {
			t.Fatalf("missing %q in notes:\n%s", want, notes)
		}
	}
	withBPF := strings.Join(guestHookNotes(vm.ExecutionResult{ActiveLSMs: []string{"selinux", "bpf"}}, []string{"lsm/socket_create"}), "\n")
	if strings.Contains(withBPF, "not active") {
		t.Fatalf("bpf is active, no warning expected:\n%s", withBPF)
	}
	noLSMProgs := strings.Join(guestHookNotes(vm.ExecutionResult{ActiveLSMs: []string{"selinux"}}, []string{"kprobe/x"}), "\n")
	if strings.Contains(noLSMProgs, "not active") {
		t.Fatalf("no lsm/ programs, no warning expected:\n%s", noLSMProgs)
	}
}
