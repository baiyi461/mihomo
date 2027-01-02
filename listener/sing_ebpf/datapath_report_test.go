//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"context"
	"strings"
	"testing"
	"time"

	MEBPF "github.com/metacubex/mihomo-ebpf"
	EBPFRuntime "github.com/metacubex/mihomo-ebpf/runtime"
)

type scriptedDatapathStatSource struct {
	script [][]datapathStatReading
	tick   int
}

func (s *scriptedDatapathStatSource) readDatapathStats() []datapathStatReading {
	if s.tick >= len(s.script) {
		return nil
	}
	readings := s.script[s.tick]
	s.tick++
	return readings
}

type capturedDatapathReport struct {
	level   datapathReportLevel
	message string
}

func runDatapathReportScript(script [][]datapathStatReading) []capturedDatapathReport {
	var captured []capturedDatapathReport
	reporter := newDatapathReporter(
		&scriptedDatapathStatSource{script: script},
		func(level datapathReportLevel, message string) {
			captured = append(captured, capturedDatapathReport{level: level, message: message})
		},
	)
	for range script {
		reporter.report()
	}
	return captured
}

func reading(stat datapathStat, total uint64) datapathStatReading {
	return datapathStatReading{stat: stat, total: total}
}

func TestDatapathReportMeasuresFirstIntervalAndSuppressesUnmoved(t *testing.T) {
	captured := runDatapathReportScript([][]datapathStatReading{
		{reading(datapathStatTCListenerSocketMissing, 40), reading(datapathStatSharedRewriteFailure, 2)},
		{reading(datapathStatTCListenerSocketMissing, 40), reading(datapathStatSharedRewriteFailure, 2)},
		{reading(datapathStatTCListenerSocketMissing, 43), reading(datapathStatSharedRewriteFailure, 2)},
		{
			reading(datapathStatTCListenerSocketMissing, 43),
			reading(datapathStatSharedRewriteFailure, 5),
			reading(datapathStatTCSKAssignFailed, 7),
		},
	})
	if len(captured) != 3 {
		t.Fatalf("emitted %d lines, want 3: %+v", len(captured), captured)
	}
	if !strings.Contains(captured[0].message, "tc_listener_socket_missing=40 (total 40)") ||
		!strings.Contains(captured[0].message, "shared_rewrite_failure=2 (total 2)") {
		t.Fatalf("the first interval was not measured from zero: %q", captured[0].message)
	}
	if strings.Contains(captured[1].message, "shared_rewrite_failure") ||
		!strings.Contains(captured[1].message, "tc_listener_socket_missing=3 (total 43)") {
		t.Fatalf("second interval reported an unmoved counter: %q", captured[1].message)
	}
	if strings.Contains(captured[2].message, "tc_listener_socket_missing") ||
		!strings.Contains(captured[2].message, "shared_rewrite_failure=3 (total 5)") ||
		!strings.Contains(captured[2].message, "tc_sk_assign_failed=7 (total 7)") {
		t.Fatalf("late counter or delta was misreported: %q", captured[2].message)
	}
}

func TestDatapathReportRebaselinesOnResetAndWrap(t *testing.T) {
	for _, test := range []struct {
		name     string
		script   [][]datapathStatReading
		emit     int
		contains []string
	}{
		{
			name: "reset",
			script: [][]datapathStatReading{
				{reading(datapathStatSharedTokenReservationFailure, 20)},
				{reading(datapathStatSharedTokenReservationFailure, 2)},
				{reading(datapathStatSharedTokenReservationFailure, 6)},
			},
			emit:     2,
			contains: []string{"shared_token_reservation_failure=4 (total 6)"},
		},
		{
			name: "wrap",
			script: [][]datapathStatReading{
				{reading(datapathStatTCSKAssignFailed, ^uint64(0)-5)},
				{reading(datapathStatTCSKAssignFailed, ^uint64(0))},
				{reading(datapathStatTCSKAssignFailed, 1)},
				{reading(datapathStatTCSKAssignFailed, 4)},
			},
			emit: 3,
			contains: []string{
				"tc_sk_assign_failed=5 (total 18446744073709551615)",
				"tc_sk_assign_failed=3 (total 4)",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			captured := runDatapathReportScript(test.script)
			if len(captured) != test.emit {
				t.Fatalf("emitted %d lines, want %d: %+v", len(captured), test.emit, captured)
			}
			for index, want := range test.contains {
				got := captured[len(captured)-len(test.contains)+index]
				if got.level != datapathReportInfo || !strings.Contains(got.message, want) {
					t.Fatalf("interval %d = %+v, want info containing %q", index, got, want)
				}
			}
		})
	}
}

func TestDatapathReportGradesAndEscalatesEveryCounter(t *testing.T) {
	for stat := datapathStat(0); stat < datapathStatCount; stat++ {
		descriptor := datapathStatDescriptors[stat]
		if descriptor.name == "" {
			t.Fatalf("datapathStat %d has no descriptor", stat)
		}
		t.Run(descriptor.name, func(t *testing.T) {
			if descriptor.level < datapathReportInfo {
				t.Fatalf("level = %v, want at least info", descriptor.level)
			}
			if descriptor.heavy == 0 {
				t.Fatalf("heavy = 0: this counter could never escalate past info")
			}
			captured := runDatapathReportScript([][]datapathStatReading{
				{reading(stat, 1)},
				{reading(stat, 1+descriptor.heavy)},
				{reading(stat, 2+2*descriptor.heavy)},
			})
			if len(captured) != 3 {
				t.Fatalf("emitted %d lines, want 3: %+v", len(captured), captured)
			}
			if captured[0].level != datapathReportInfo || captured[1].level != datapathReportInfo {
				t.Fatalf("an interval at or below heavy escalated: %+v", captured[:2])
			}
			if captured[2].level != datapathReportWarn {
				t.Fatalf("a delta past heavy graded %v, want warn", captured[2].level)
			}
		})
	}
}

func TestDatapathReportTakesTheMostSevereLevel(t *testing.T) {
	light := reading(datapathStatSharedRewriteFailure, 3)
	heavy := reading(datapathStatTCListenerSocketMissing, datapathHeavySustainedDelta+1)
	for _, test := range []struct {
		name     string
		readings []datapathStatReading
	}{
		{name: "heavy first", readings: []datapathStatReading{heavy, light}},
		{name: "heavy last", readings: []datapathStatReading{light, heavy}},
	} {
		t.Run(test.name, func(t *testing.T) {
			captured := runDatapathReportScript([][]datapathStatReading{test.readings})
			if len(captured) != 1 || captured[0].level != datapathReportWarn {
				t.Fatalf("captured = %+v, want one warn line", captured)
			}
			for _, field := range []string{"shared_rewrite_failure=3", "tc_listener_socket_missing=101"} {
				if !strings.Contains(captured[0].message, field) {
					t.Fatalf("line is missing %q: %q", field, captured[0].message)
				}
			}
		})
	}
}

func TestDatapathReportCarriesFailedReadAndIgnoresUnknownStats(t *testing.T) {
	captured := runDatapathReportScript([][]datapathStatReading{
		nil,
		{reading(datapathStatTCListenerSocketMissing, 10), reading(-1, 5)},
		nil,
		{reading(datapathStatTCListenerSocketMissing, 13), reading(datapathStatCount, 9)},
	})
	if len(captured) != 2 {
		t.Fatalf("emitted %d lines, want 2: %+v", len(captured), captured)
	}
	if !strings.Contains(captured[0].message, "tc_listener_socket_missing=10 (total 10)") {
		t.Fatalf("a failed read disturbed the baseline: %q", captured[0].message)
	}
	if !strings.Contains(captured[1].message, "tc_listener_socket_missing=3 (total 13)") {
		t.Fatalf("the skipped interval's events were lost or re-counted: %q", captured[1].message)
	}
}

type risingDatapathStatSource struct{ total uint64 }

func (s *risingDatapathStatSource) readDatapathStats() []datapathStatReading {
	s.total++
	return []datapathStatReading{reading(datapathStatTCListenerSocketMissing, s.total)}
}

func TestDatapathReportLoopTicksAndStops(t *testing.T) {
	lines := make(chan capturedDatapathReport, 16)
	reporter := newDatapathReporter(&risingDatapathStatSource{}, func(level datapathReportLevel, message string) {
		select {
		case lines <- capturedDatapathReport{level: level, message: message}:
		default:
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runDatapathReports(ctx, time.Millisecond, reporter)
	}()
	select {
	case line := <-lines:
		if !strings.Contains(line.message, "tc_listener_socket_missing=1") {
			t.Fatalf("unexpected line: %q", line.message)
		}
	case <-time.After(10 * time.Second):
		cancel()
		<-done
		t.Fatal("reporter loop never produced a line")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("reporter loop did not stop on cancel")
	}
}

func TestDatapathReporterOwnershipAndGate(t *testing.T) {
	empty := &Inbound{}
	empty.startDatapathReporter()
	if empty.datapathReportCancel != nil {
		t.Fatal("reporter started with nothing to read")
	}

	i := &Inbound{}
	i.startDatapathReportLoop(&scriptedDatapathStatSource{}, time.Millisecond)
	done := i.datapathReportDone
	i.stopDatapathReporter()
	select {
	case <-done:
	default:
		t.Fatal("reporter still running")
	}
	if i.datapathReportCancel != nil || i.datapathReportDone != nil {
		t.Fatal("reporter state not cleared")
	}
	i.stopDatapathReporter()

	for _, test := range []struct {
		name  string
		build func(*Inbound)
		want  bool
	}{
		{name: "nothing to read", build: func(*Inbound) {}, want: false},
		{name: "TC data plane without a backend", build: func(i *Inbound) {
			i.setTCDataPlane(EBPFRuntime.NewUnstartedTCRuntime(nil))
		}, want: false},
		{name: "TC only", build: func(i *Inbound) {
			i.setTCDataPlane(EBPFRuntime.NewUnstartedTCRuntime(&MEBPF.TCBackend{}))
		}, want: true},
		{name: "shared rewrite only", build: func(i *Inbound) { i.sharedRewrite = &sharedRewrite{} }, want: true},
		{name: "cgroup only", build: func(i *Inbound) { i.setCgroupBackend(&cgroupBackend{}) }, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			inbound := &Inbound{}
			test.build(inbound)
			if got := inbound.hasDatapathStatSource(); got != test.want {
				t.Fatalf("hasDatapathStatSource = %v, want %v", got, test.want)
			}
		})
	}
}

func TestDatapathStatReadingsLabelEachTCCounterAsItself(t *testing.T) {
	readings := tcDatapathStatReadings(MEBPF.TCStats{
		SocketLookupFailures: 1, SKAssignFailures: 2, AssignmentUpdateFailures: 3,
		ReturnGenerationMismatch: 4, ReturnUpdateFailures: 5, ReturnFlowMissing: 6, ReturnConflicts: 7,
	})
	got := make(map[datapathStat]uint64, len(readings))
	for _, reading := range readings {
		got[reading.stat] = reading.total
	}
	for stat, want := range map[datapathStat]uint64{
		datapathStatTCListenerSocketMissing:    1,
		datapathStatTCSKAssignFailed:           2,
		datapathStatTCAssignmentUpdateFailed:   3,
		datapathStatTCReturnGenerationMismatch: 4,
		datapathStatTCReturnUpdateFailed:       5,
		datapathStatTCReturnLookupFailed:       6,
		datapathStatTCReturnConflict:           7,
	} {
		if got[stat] != want {
			t.Fatalf("%s reported %d, want %d -- the field and its identity disagree",
				datapathStatDescriptors[stat].name, got[stat], want)
		}
	}
	if len(readings) != 7 {
		t.Fatalf("got %d TC readings, want 7", len(readings))
	}
}
