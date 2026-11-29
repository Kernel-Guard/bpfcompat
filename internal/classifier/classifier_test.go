package classifier

import (
	"strings"
	"testing"
)

func TestClassifyMissingBTF(t *testing.T) {
	result := Classify(Input{
		LoadStatus:         "fail",
		KernelBTFAvailable: false,
		ArtifactHasBTFExt:  true,
	})
	if result.Code != "MISSING_BTF" {
		t.Fatalf("expected MISSING_BTF, got %s", result.Code)
	}
}

func TestClassifyAttachFailure(t *testing.T) {
	result := Classify(Input{
		LoadStatus:   "pass",
		AttachStatus: "fail",
		AttachMode:   "required",
	})
	if result.Code != "UNSUPPORTED_ATTACH_TYPE" {
		t.Fatalf("expected UNSUPPORTED_ATTACH_TYPE, got %s", result.Code)
	}
}

func TestClassifyCapabilityFailure(t *testing.T) {
	result := Classify(Input{
		LoadStatus: "fail",
		LoadError:  "Operation not permitted",
	})
	if result.Code != "CAPABILITY_FAILURE" {
		t.Fatalf("expected CAPABILITY_FAILURE, got %s", result.Code)
	}
}

func TestClassifyPolicyDeniedLockdown(t *testing.T) {
	result := Classify(Input{
		LoadStatus: "fail",
		LibbpfLog: "libbpf: kernel lockdown is enabled; BPF is restricted\n" +
			"libbpf: failed to load object: Operation not permitted\n",
		LoadError: "Operation not permitted",
	})
	if result.Code != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED, got %s", result.Code)
	}
	if result.Confidence != "high" {
		t.Fatalf("expected high confidence, got %q", result.Confidence)
	}
}

func TestClassifyUnsupportedMapTypePreferredOverMissingBTF(t *testing.T) {
	result := Classify(Input{
		LoadStatus:         "fail",
		KernelBTFAvailable: false,
		ArtifactHasBTFExt:  true,
		LibbpfLog: "libbpf: Kernel doesn't support BTF, skipping uploading it.\n" +
			"libbpf: map 'events': failed to create: Invalid argument(-22)\n",
		LoadError: "Invalid argument",
	})
	if result.Code != "UNSUPPORTED_MAP_TYPE" {
		t.Fatalf("expected UNSUPPORTED_MAP_TYPE, got %s", result.Code)
	}
	if result.Confidence != "high" {
		t.Fatalf("expected high confidence from structured libbpf line, got %q", result.Confidence)
	}
	if !strings.Contains(result.Reason, `"events"`) {
		t.Fatalf("expected reason to name the failing map, got %q", result.Reason)
	}
}

func TestClassifyUnsupportedMapTypeNamesAegisBloomMap(t *testing.T) {
	result := Classify(Input{
		LoadStatus: "fail",
		LibbpfLog: "libbpf: map 'agent_meta_map': created successfully, fd=13\n" +
			"libbpf: map 'deny_bloom': failed to create: Invalid argument(-22)\n" +
			"libbpf: failed to load object '/tmp/aegis.bpf.o'\n",
		LoadError: "Invalid argument",
	})
	if result.Code != "UNSUPPORTED_MAP_TYPE" {
		t.Fatalf("expected UNSUPPORTED_MAP_TYPE, got %s", result.Code)
	}
	if result.Confidence != "high" {
		t.Fatalf("expected high confidence, got %q", result.Confidence)
	}
	if !strings.Contains(result.Reason, `"deny_bloom"`) {
		t.Fatalf("expected reason to name deny_bloom, got %q", result.Reason)
	}
}

func TestClassifyUnsupportedMapTypeMediumWhenOnlyLooseMatch(t *testing.T) {
	result := Classify(Input{
		LoadStatus: "fail",
		LibbpfLog:  "libbpf: failed to create map of type ringbuf",
		LoadError:  "Invalid argument",
	})
	if result.Code != "UNSUPPORTED_MAP_TYPE" {
		t.Fatalf("expected UNSUPPORTED_MAP_TYPE, got %s", result.Code)
	}
	if result.Confidence != "medium" {
		t.Fatalf("expected medium confidence on loose match, got %q", result.Confidence)
	}
}

func TestClassifyCoreRelocationFailure(t *testing.T) {
	result := Classify(Input{
		LoadStatus:         "fail",
		KernelBTFAvailable: true,
		ArtifactHasBTFExt:  true,
		LibbpfLog: "libbpf: prog 'x': relo #0: no matching targets found\n" +
			"libbpf: failed to resolve CO-RE relocation\n",
		LoadError: "Invalid argument",
	})
	if result.Code != "CORE_RELOCATION_FAILURE" {
		t.Fatalf("expected CORE_RELOCATION_FAILURE, got %s", result.Code)
	}
}

func TestClassifyDoesNotTreatKernelBTFPathAsMissingBTF(t *testing.T) {
	result := Classify(Input{
		LoadStatus:         "fail",
		KernelBTFAvailable: true,
		ArtifactHasBTFExt:  true,
		LibbpfLog:          "libbpf: loading kernel BTF '/sys/kernel/btf/vmlinux': 0\n",
		LoadError:          "Invalid argument",
	})
	if result.Code == "MISSING_BTF" {
		t.Fatalf("did not expect MISSING_BTF when kernel BTF path appears without BTF load failure")
	}
}

func TestClassifyUnsupportedProgramTypeForFentryOnKernel54(t *testing.T) {
	result := Classify(Input{
		LoadStatus:      "fail",
		LoadErrorCode:   -22,
		LoadError:       "Invalid argument",
		KernelRelease:   "5.4.0-204-generic",
		ProgramSections: []string{"fentry/do_unlinkat"},
		LibbpfLog: "libbpf: sec 'fentry/do_unlinkat': found program 'do_unlinkat'\n" +
			"libbpf: prog 'do_unlinkat': failed to load: Invalid argument\n",
	})
	if result.Code != "UNSUPPORTED_PROGRAM_TYPE" {
		t.Fatalf("expected UNSUPPORTED_PROGRAM_TYPE, got %s", result.Code)
	}
	if result.Confidence != "high" {
		t.Fatalf("expected high confidence, got %q", result.Confidence)
	}
	if !strings.Contains(result.Reason, "kernel 5.4") {
		t.Fatalf("expected kernel version in reason, got %q", result.Reason)
	}
}

// A verifier log from an LSM program carries the section name ("lsm/...")
// and BPF_PROG source lines. Those must not be read as a host security
// policy denial: this is the RHEL 9.8 rejection of an LSM program whose
// return value the verifier cannot bound to [-4095, 0].
const lsmReturnRangeLog = `libbpf: prog 'cve_2026_31431_alg_splice': BPF program load failed: Invalid argument
libbpf: prog 'cve_2026_31431_alg_splice': -- BEGIN PROG LOAD LOG --
; int BPF_PROG(cve_2026_31431_alg_splice, struct socket *sock, @ cve-2026-31431-alg-splice-block.bpf.c:35
28: (57) r0 &= -13
29: (95) exit
At program exit the register R0 has smin=0 smax=4294967283 should have been in [-4095, 0]
processed 30 insns (limit 1000000) max_states_per_insn 0 total_states 2 peak_states 2 mark_read 1
-- END PROG LOAD LOG --
libbpf: prog 'cve_2026_31431_alg_splice': failed to load: -22
libbpf: failed to load object '/tmp/bpfcompat/input/lsm.bpf.o'
`

func TestClassifyLSMReturnRangeIsVerifierRejectionNotPolicy(t *testing.T) {
	result := Classify(Input{
		LoadStatus:         "fail",
		LoadErrorCode:      -22,
		LoadError:          "Invalid argument",
		KernelBTFAvailable: true,
		ArtifactHasBTF:     true,
		ArtifactHasBTFExt:  true,
		LibbpfLog:          lsmReturnRangeLog,
		KernelRelease:      "5.14.0-687.5.3.el9_8.x86_64",
		ProgramSections:    []string{"lsm/socket_sendmsg"},
	})
	if result.Code != "VERIFIER_REJECTION" {
		t.Fatalf("expected VERIFIER_REJECTION, got %s (%s)", result.Code, result.Reason)
	}
	if result.Confidence != "high" {
		t.Fatalf("expected high confidence for an explicit return-range rejection, got %s", result.Confidence)
	}
	if !strings.Contains(result.Reason, "[-4095, 0]") {
		t.Fatalf("reason should quote the required return range, got %q", result.Reason)
	}
}

func TestClassifyLSMSectionNameAloneIsNotPolicyDenied(t *testing.T) {
	result := Classify(Input{
		LoadStatus:         "fail",
		LoadErrorCode:      -13,
		LoadError:          "Permission denied",
		KernelBTFAvailable: true,
		ArtifactHasBTFExt:  true,
		LibbpfLog:          "libbpf: prog 'block': -- BEGIN PROG LOAD LOG --\nR1 invalid mem access 'scalar'\n-- END PROG LOAD LOG --\nlibbpf: prog 'block': failed to load: -13\n",
		ProgramSections:    []string{"lsm/socket_create"},
	})
	if result.Code == "POLICY_DENIED" {
		t.Fatalf("an lsm/ section name must not imply a policy denial: %+v", result)
	}
	if result.Code != "VERIFIER_REJECTION" {
		t.Fatalf("expected VERIFIER_REJECTION, got %s", result.Code)
	}
}

func TestClassifyPolicyDeniedSELinuxStillMatches(t *testing.T) {
	result := Classify(Input{
		LoadStatus: "fail",
		LoadError:  "Permission denied",
		LibbpfLog:  "libbpf: Error in bpf_object__probe_loading(): avc: denied { prog_load } by SELinux security policy",
	})
	if result.Code != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED, got %s", result.Code)
	}
}

func TestClassifyFexitTargetMissingFromKernelBTF(t *testing.T) {
	result := Classify(Input{
		LoadStatus:         "fail",
		LoadErrorCode:      -3,
		LoadError:          "No such process",
		KernelBTFAvailable: true,
		ArtifactHasBTF:     true,
		ArtifactHasBTFExt:  true,
		LibbpfLog: "libbpf: prog 'cve_2026_31431_copyfail': failed to find kernel BTF type ID of 'aead_recvmsg': -3\n" +
			"libbpf: prog 'cve_2026_31431_copyfail': failed to prepare load attributes: -3\n" +
			"libbpf: prog 'cve_2026_31431_copyfail': failed to load: -3\n",
		KernelRelease:   "6.1.0-47-cloud-amd64",
		ProgramSections: []string{"lsm/socket_sendmsg", "fexit/aead_recvmsg"},
	})
	if result.Code != "UNSUPPORTED_ATTACH_TYPE" {
		t.Fatalf("expected UNSUPPORTED_ATTACH_TYPE, got %s (%s)", result.Code, result.Reason)
	}
	if result.Confidence != "high" {
		t.Fatalf("expected high confidence, got %s", result.Confidence)
	}
	if !strings.Contains(result.Reason, "aead_recvmsg") {
		t.Fatalf("reason should name the missing target, got %q", result.Reason)
	}
}
