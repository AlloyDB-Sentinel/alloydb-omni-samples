package main

import (
	"context"
	"encoding/csv"
	"math"
	"os"
	"path/filepath"
	"testing"

	auditpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	predictionpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/proto"
	"google.golang.org/protobuf/encoding/protodelim"
)

func TestEmpiricalToleranceMatchesNearestRankAndEndpoints(t *testing.T) {
	for _, tc := range []struct{ p, want float64 }{{0, 1}, {.01, 1}, {.5, 2}, {.99, 4}, {1, 4}} {
		got, err := empiricalThreshold([]float64{1, 2, 3, 4}, tc.p)
		if err != nil || got != tc.want {
			t.Fatalf("p=%g got=%g err=%v", tc.p, got, err)
		}
	}
	if _, err := empiricalThreshold([]float64{1, 2}, math.NaN()); err == nil {
		t.Fatal("accepted NaN percentile")
	}
}
func TestOfflineToleranceGroundTruthAndStrictBoundary(t *testing.T) {
	source := t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "validation"), 0755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(source, "validation", "logs.binproto"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		e := &auditpb.AuditLogEntry{}
		e.SetNormalizedQueryTemplate("A")
		e.SetIsGroundTruthAnomalous(i == 2)
		if _, err = protodelim.MarshalTo(f, e); err != nil {
			t.Fatal(err)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	makeReport := func(values []float64) *predictionpb.WindowScoreReport {
		r := &predictionpb.WindowScoreReport{}
		r.SetWindowLength(2)
		r.SetScoringVersion("variance_rms_v1")
		r.SetCompleteWindows(int64(len(values)))
		r.SetTotalActions(int64(2 * len(values)))
		var windows []*predictionpb.WindowScore
		for i, value := range values {
			w := &predictionpb.WindowScore{}
			w.SetWindowIndex(int64(i))
			w.SetStartAction(int64(2 * i))
			w.SetEndAction(int64(2*i + 2))
			w.SetScore(value)
			windows = append(windows, w)
		}
		r.SetWindows(windows)
		return r
	}
	calibration := makeReport([]float64{1, 2, 3, 4})
	validation := makeReport([]float64{1, 2, 4})
	validation.SetThreshold(2)
	for _, w := range validation.GetWindows() {
		w.SetIsAnomalous(w.GetScore() > 2)
	}
	if err = writeJSON(filepath.Join(source, "calibration_scores.json"), calibration); err != nil {
		t.Fatal(err)
	}
	if err = writeJSON(filepath.Join(source, "validation_scores.json"), validation); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "tolerance")
	if err = runToleranceSweep(context.Background(), source, out, 3, 0, 1, .05); err != nil {
		t.Fatal(err)
	}
	results, err := os.Open(filepath.Join(out, "results.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer results.Close()
	rows, err := csv.NewReader(results).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatal("wrong number of settings")
	}
	// CSV fields TP/FP/TN/FN at 4..7. Equality to a threshold is never anomalous.
	want := [][4]string{{"1", "1", "1", "0"}, {"0", "1", "1", "1"}, {"0", "0", "2", "1"}}
	for i, row := range rows[1:] {
		for j := 0; j < 4; j++ {
			if row[4+j] != want[i][j] {
				t.Fatalf("row %d incorrect confusion counts: %v", i, row)
			}
		}
	}
}
