//go:build with_ebpf && (linux || android)

package core

import (
	"fmt"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestVerifierLogRetryMaskedError(t *testing.T) {
	for _, testCase := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "rejected log buffer", err: fmt.Errorf("program p: %w", &CiliumEBPF.VerifierError{Cause: unix.EINVAL}), want: true},
		{name: "verifier rejection", err: &CiliumEBPF.VerifierError{Cause: unix.EINVAL, Log: []string{"invalid func unknown#99"}}, want: false},
		{name: "complexity limit", err: &CiliumEBPF.VerifierError{Cause: unix.E2BIG}, want: false},
		{name: "no verifier error", err: unix.EINVAL, want: false},
	} {
		if got := verifierLogRetryMaskedError(testCase.err); got != testCase.want {
			t.Errorf("%s: verifierLogRetryMaskedError = %v, want %v", testCase.name, got, testCase.want)
		}
	}
}
