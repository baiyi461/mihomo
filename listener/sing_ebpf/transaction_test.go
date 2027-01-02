//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"errors"
	"slices"
	"testing"
)

func recordingStep(name string, order *[]string, applyErr error) reversibleStep {
	return reversibleStep{
		name: name,
		apply: func() error {
			*order = append(*order, "apply:"+name)
			return applyErr
		},
		revert: func() error {
			*order = append(*order, "revert:"+name)
			return nil
		},
	}
}

func TestApplyReversibleSteps(t *testing.T) {
	failure := errors.New("map is full")
	closed := errors.New("closed")
	for _, test := range []struct {
		name    string
		steps   func(*[]string) []reversibleStep
		want    []string
		wantErr error
	}{
		{
			name: "all succeed in order",
			steps: func(order *[]string) []reversibleStep {
				return []reversibleStep{
					recordingStep("TC", order, nil),
					recordingStep("cgroup", order, nil),
					recordingStep("shared", order, nil),
				}
			},
			want: []string{"apply:TC", "apply:cgroup", "apply:shared"},
		},
		{
			name: "middle failure reverts earlier step only",
			steps: func(order *[]string) []reversibleStep {
				return []reversibleStep{
					recordingStep("TC", order, nil),
					recordingStep("cgroup", order, failure),
					recordingStep("shared", order, nil),
				}
			},
			want:    []string{"apply:TC", "apply:cgroup", "revert:TC"},
			wantErr: failure,
		},
		{
			name: "last failure reverts newest first",
			steps: func(order *[]string) []reversibleStep {
				return []reversibleStep{
					recordingStep("TC", order, nil),
					recordingStep("cgroup", order, nil),
					recordingStep("shared", order, closed),
				}
			},
			want:    []string{"apply:TC", "apply:cgroup", "apply:shared", "revert:cgroup", "revert:TC"},
			wantErr: closed,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var order []string
			err := applyReversibleSteps(test.steps(&order))
			if (err == nil) != (test.wantErr == nil) {
				t.Fatalf("error = %v, want %v", err, test.wantErr)
			}
			if err != nil && !errors.Is(err, test.wantErr) {
				t.Fatalf("error lost the cause: %v", err)
			}
			if !slices.Equal(order, test.want) {
				t.Fatalf("order = %v, want %v", order, test.want)
			}
		})
	}
}

func TestApplyReversibleStepsKeepsTheCauseWhenRevertFails(t *testing.T) {
	cause := errors.New("map is full")
	revertFailure := errors.New("backend closed")
	steps := []reversibleStep{
		{
			name:   "TC",
			apply:  func() error { return nil },
			revert: func() error { return revertFailure },
		},
		{
			name:   "cgroup",
			apply:  func() error { return cause },
			revert: func() error { return nil },
		},
	}

	err := applyReversibleSteps(steps)
	if !errors.Is(err, cause) {
		t.Fatalf("original cause was lost: %v", err)
	}
	if !errors.Is(err, revertFailure) {
		t.Fatalf("failed revert was not reported: %v", err)
	}
}
