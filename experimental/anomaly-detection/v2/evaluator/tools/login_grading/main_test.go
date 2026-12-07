package main

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protodelim"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	findingpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/evaluator"
)

func writeTestFindings(t *testing.T, isFlaggedByTimestamp map[int64]bool, attackTimestamps map[int64]bool) *bufio.Reader {
	t.Helper()
	var buffer bytes.Buffer
	for timestampMs := int64(1000); timestampMs <= 4000; timestampMs += 1000 {
		event := &genpb.ConnectionEvent{}
		event.SetTimestampMs(timestampMs)
		event.SetDbUser("alice")
		if attackTimestamps[timestampMs] {
			event.SetIsGroundTruthAnomalous(true)
			event.SetGroundTruthProfile(genpb.AttackerProfile_ATTACKER_PROFILE_BURST_ATTACKER)
		}
		finding := &findingpb.LoginFinding{}
		finding.SetEvent(event)
		finding.SetIsFlagged(isFlaggedByTimestamp[timestampMs])
		if _, err := protodelim.MarshalTo(&buffer, finding); err != nil {
			t.Fatalf("MarshalTo() error = %v", err)
		}
	}
	return bufio.NewReader(bytes.NewReader(buffer.Bytes()))
}

func TestGradeFindingsAndPrintReport(t *testing.T) {
	// Attacks at 1000 and 2000, flagged at 1000 and 3000: one caught, one missed, one false alarm, one ignored.
	reader := writeTestFindings(t, map[int64]bool{1000: true, 3000: true}, map[int64]bool{1000: true, 2000: true})
	report, err := gradeFindings(reader, time.Hour)
	if err != nil {
		t.Fatalf("gradeFindings() error = %v", err)
	}
	want := evaluator.ConfusionCounts{TruePositives: 1, FalseNegatives: 1, FalsePositives: 1, TrueNegatives: 1}
	if report.Overall != want {
		t.Errorf("Overall = %+v, want %+v", report.Overall, want)
	}

	var output bytes.Buffer
	reports := []evaluator.LoginGradeReport{report}
	if err := printReport(&output, []string{"seed_42"}, reports, evaluator.AverageSeedReports(reports), 10); err != nil {
		t.Fatalf("printReport() error = %v", err)
	}
	for _, wantText := range []string{"seed_42", "precision 50.0%", "recall 50.0%", "BURST_ATTACKER", "alice"} {
		if !strings.Contains(output.String(), wantText) {
			t.Errorf("report does not contain %q:\n%s", wantText, output.String())
		}
	}
}
