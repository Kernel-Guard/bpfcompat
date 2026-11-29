package runner

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/kernel-guard/bpfcompat/pkg/schema"
)

// kernelCrash is a guest kernel oops/panic that the serial console attributes
// to the BPF subsystem: the faulting function or a frame in its call trace is
// part of BPF program load, attach or execution.
type kernelCrash struct {
	Headline string // the BUG:/Oops/general protection line
	Function string // function from the first in-kernel RIP line
	Stage    string // load, attach, or kernel
	Frames   []string
}

var (
	ansiEscapeRe   = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	crashStartRe   = regexp.MustCompile(`(BUG: kernel NULL pointer dereference.*|BUG: unable to handle .*|general protection fault.*|Kernel panic - not syncing.*|kernel BUG at .*)`)
	crashRIPRe     = regexp.MustCompile(`RIP: 0010:([A-Za-z0-9_.]+)\+0x`)
	crashFrameRe   = regexp.MustCompile(`\]\s+(?:\? )?([A-Za-z0-9_.]+)\+0x[0-9a-f]+/0x[0-9a-f]+`)
	crashEndRe     = regexp.MustCompile(`---\[ end (trace|Kernel panic)`)
	bpfLoadFrames  = []string{"bpf_prog_load", "bpf_check", "do_check_common", "check_helper_call"}
	bpfAttachFrame = []string{"bpf_link_", "bpf_tracing_prog_attach", "bpf_trampoline_link", "bpf_raw_tp_link_attach", "bpf_lsm_", "perf_event_attach_bpf_prog", "bpf_kprobe_multi_link_attach"}
	bpfAnyFrame    = []string{"__sys_bpf", "__x64_sys_bpf", "bpf_prog_run", "__bpf_prog_run", "bpf_trace_run", "bpf_dispatcher", "bpf_trampoline", "___bpf_prog_run"}
)

// crashScanLimit bounds how many lines after the BUG line are read as the
// oops record. A trace is ~60-80 lines; the end marker usually comes first.
const crashScanLimit = 120

// detectBPFKernelCrash scans a guest serial log for the first kernel oops or
// panic and reports it only when BPF is on the faulting path. An oops with no
// BPF frame (a driver probe, a filesystem bug) says nothing about the artifact
// under test and is left to the existing infra/compat handling.
func detectBPFKernelCrash(serialLogPath string) (kernelCrash, bool) {
	if strings.TrimSpace(serialLogPath) == "" {
		return kernelCrash{}, false
	}
	f, err := os.Open(serialLogPath)
	if err != nil {
		return kernelCrash{}, false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	var crash kernelCrash
	inCrash := false
	remaining := 0
	for scanner.Scan() {
		line := ansiEscapeRe.ReplaceAllString(scanner.Text(), "")
		if !inCrash {
			if m := crashStartRe.FindString(line); m != "" {
				inCrash = true
				remaining = crashScanLimit
				crash.Headline = strings.TrimSpace(m)
			}
			continue
		}
		if crashEndRe.MatchString(line) {
			break
		}
		remaining--
		if remaining <= 0 {
			break
		}
		if crash.Function == "" {
			if m := crashRIPRe.FindStringSubmatch(line); m != nil {
				crash.Function = m[1]
				crash.Frames = append(crash.Frames, m[1])
				continue
			}
		}
		if m := crashFrameRe.FindStringSubmatch(line); m != nil {
			crash.Frames = append(crash.Frames, m[1])
		}
	}
	if !inCrash {
		return kernelCrash{}, false
	}

	switch {
	case framesContain(crash.Frames, bpfLoadFrames...):
		crash.Stage = "load"
	case framesContain(crash.Frames, bpfAttachFrame...):
		crash.Stage = "attach"
	case framesContain(crash.Frames, bpfAnyFrame...) || strings.HasPrefix(crash.Function, "bpf_"):
		crash.Stage = "kernel"
	default:
		return kernelCrash{}, false
	}
	return crash, true
}

func framesContain(frames []string, needles ...string) bool {
	for _, frame := range frames {
		base := frame
		if i := strings.IndexByte(base, '.'); i > 0 {
			base = base[:i] // check_helper_call.isra.0 -> check_helper_call
		}
		for _, needle := range needles {
			if strings.HasSuffix(needle, "_") {
				if strings.HasPrefix(base, needle) {
					return true
				}
				continue
			}
			if base == needle {
				return true
			}
		}
	}
	return false
}

// applyKernelCrashEvidence turns a BPF-attributed guest kernel crash into a
// compatibility failure. It runs after every executor path, because the crash
// usually shows up as something else: a hung or rebooted guest (infra_error,
// "connection closed by remote host"), a killed loader (command exit 137), or
// a missing result file. The serial console is the evidence of what happened.
func applyKernelCrashEvidence(target schema.Target, infraErr, requiredFail bool) (schema.Target, bool, bool) {
	serial := target.SerialLog
	if strings.TrimSpace(serial) == "" && strings.TrimSpace(target.VMRunDir) != "" {
		serial = filepath.Join(target.VMRunDir, "serial.log")
	}
	crash, ok := detectBPFKernelCrash(serial)
	if !ok {
		return target, infraErr, requiredFail
	}

	previous := target.Status
	if target.InfraError != "" {
		target.Notes = append(target.Notes, "superseded infra error (caused by the kernel crash): "+target.InfraError)
		target.InfraError = ""
	}
	target.Status = "fail"
	target.FailedStage = crash.Stage
	target.ClassificationCode = "KERNEL_CRASH"
	target.ClassificationConfidence = "high"
	target.ClassificationReason = fmt.Sprintf("Guest kernel crashed in %s while handling this artifact (%s).", crash.Function, crash.Headline)
	trace := crash.Frames
	if len(trace) > 8 {
		trace = trace[:8]
	}
	target.Notes = append(target.Notes,
		fmt.Sprintf("kernel crash: %s; RIP %s; stage %s; frames: %s", crash.Headline, crash.Function, crash.Stage, strings.Join(trace, " <- ")),
		fmt.Sprintf("kernel crash overrides target status %q", previous),
		"classification: KERNEL_CRASH (high)",
		"remediation: this kernel crashes on the artifact. Check whether the kernel has the upstream fix for the faulting function, and avoid the triggering program on this kernel until it does.",
	)
	return target, false, target.Required
}
