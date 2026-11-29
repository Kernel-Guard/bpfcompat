package runner

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernel-guard/bpfcompat/pkg/schema"
)

func crashFixture(name string) string {
	return filepath.Join("testdata", "kernel-crash", name)
}

func TestDetectBPFKernelCrashFromVerifierOops(t *testing.T) {
	for _, name := range []string{"debian-12-6.1-sk-storage-oops.txt", "opensuse-leap-15.6-6.4-sk-storage-oops.txt"} {
		crash, ok := detectBPFKernelCrash(crashFixture(name))
		if !ok {
			t.Fatalf("%s: expected a BPF-attributed kernel crash", name)
		}
		if crash.Function != "bpf_sk_storage_tracing_allowed" {
			t.Fatalf("%s: expected RIP function bpf_sk_storage_tracing_allowed, got %q", name, crash.Function)
		}
		if crash.Stage != "load" {
			t.Fatalf("%s: a crash under bpf_prog_load must be stage load, got %q", name, crash.Stage)
		}
		if !strings.Contains(crash.Headline, "NULL pointer dereference") {
			t.Fatalf("%s: headline should carry the BUG line, got %q", name, crash.Headline)
		}
	}
}

func TestDetectBPFKernelCrashIgnoresUnrelatedOops(t *testing.T) {
	if crash, ok := detectBPFKernelCrash(crashFixture("unrelated-driver-oops.txt")); ok {
		t.Fatalf("a driver oops with no BPF frames must not be attributed to the artifact: %+v", crash)
	}
}

func TestDetectBPFKernelCrashCleanAndMissingLogs(t *testing.T) {
	if _, ok := detectBPFKernelCrash(crashFixture("clean-boot.txt")); ok {
		t.Fatal("clean boot log must not report a crash")
	}
	if _, ok := detectBPFKernelCrash(crashFixture("does-not-exist.txt")); ok {
		t.Fatal("missing log must not report a crash")
	}
	if _, ok := detectBPFKernelCrash(""); ok {
		t.Fatal("empty path must not report a crash")
	}
}

func TestApplyKernelCrashEvidenceOverridesInfraError(t *testing.T) {
	// Amazon Linux 2023: the oops took the guest down, SSH dropped, and the
	// target was an infra_error. The serial log proves otherwise.
	target := schema.Target{
		ProfileID:   "amazon-linux-2023-6.1",
		Required:    true,
		Status:      "infra_error",
		FailedStage: "infra",
		InfraError:  "run command: ssh run failed: Connection to 127.0.0.1 closed by remote host.",
		SerialLog:   crashFixture("debian-12-6.1-sk-storage-oops.txt"),
	}
	got, infra, requiredFail := applyKernelCrashEvidence(target, true, false)
	if infra {
		t.Fatal("a BPF-attributed kernel crash is not an infrastructure error")
	}
	if !requiredFail {
		t.Fatal("a kernel crash on a required profile must fail the gate")
	}
	if got.Status != "fail" || got.ClassificationCode != "KERNEL_CRASH" || got.ClassificationConfidence != "high" {
		t.Fatalf("unexpected target: status=%s code=%s conf=%s", got.Status, got.ClassificationCode, got.ClassificationConfidence)
	}
	if got.FailedStage != "load" {
		t.Fatalf("expected failed_stage load, got %q", got.FailedStage)
	}
	if got.InfraError != "" {
		t.Fatalf("infra_error must be cleared once the cause is known, got %q", got.InfraError)
	}
	joined := strings.Join(got.Notes, "\n")
	if !strings.Contains(joined, "bpf_sk_storage_tracing_allowed") || !strings.Contains(joined, "superseded") {
		t.Fatalf("notes should name the crash site and the superseded infra error, got:\n%s", joined)
	}
}

func TestApplyKernelCrashEvidenceLeavesCleanTargetsAlone(t *testing.T) {
	target := schema.Target{ProfileID: "debian-12-6.1", Required: true, Status: "pass", SerialLog: crashFixture("clean-boot.txt")}
	got, infra, requiredFail := applyKernelCrashEvidence(target, false, false)
	if got.Status != "pass" || infra || requiredFail || got.ClassificationCode != "" {
		t.Fatalf("clean target must be unchanged: %+v infra=%v requiredFail=%v", got, infra, requiredFail)
	}
	optional := schema.Target{ProfileID: "x", Required: false, Status: "infra_error", SerialLog: crashFixture("opensuse-leap-15.6-6.4-sk-storage-oops.txt")}
	got, _, requiredFail = applyKernelCrashEvidence(optional, true, false)
	if got.ClassificationCode != "KERNEL_CRASH" || requiredFail {
		t.Fatalf("optional crash: expected KERNEL_CRASH without gating, got code=%s requiredFail=%v", got.ClassificationCode, requiredFail)
	}
}
