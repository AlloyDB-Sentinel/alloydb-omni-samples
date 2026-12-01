package service

import (
	"testing"

	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

func TestNGramWindowDecisionMetadata(t *testing.T) {
	baseline := histogramBaseline(t, []string{"A", "B"}, 1, 2)
	calibrated, err := FitNGramCalibration(baseline, calibrationReport(0, 1), .5)
	if err != nil {
		t.Fatal(err)
	}
	model, err := NewNGramScoringModel(calibrated)
	if err != nil {
		t.Fatal(err)
	}
	predict := func(action string) *modelpb.AnomalyFinding {
		e := &modelpb.AuditLogEntry{}
		e.SetNormalizedQueryTemplate(action)
		return model.Predict(e)
	}
	pending := predict("A")
	if !pending.HasWindowComplete() || pending.GetWindowComplete() || pending.HasWindowScore() {
		t.Fatal("pending finding looks like a completed decision")
	}
	model.Predict(nil)
	predict("")
	complete := predict("B")
	if !complete.GetWindowComplete() || !complete.HasWindowScore() || complete.GetWindowScore() != 0 || complete.GetWindowStartAction() != 0 || complete.GetWindowEndAction() != 2 {
		t.Fatalf("wrong first window: %v", complete)
	}
	predict("A")
	complete = predict("A")
	if !complete.GetWindowComplete() || !complete.GetIsAnomalousPredict() || complete.GetWindowStartAction() != 2 || complete.GetWindowEndAction() != 4 {
		t.Fatalf("wrong second window: %v", complete)
	}
	model.ResetLiveCounts()
	predict("A")
	complete = predict("B")
	if complete.GetWindowStartAction() != 0 || complete.GetWindowEndAction() != 2 {
		t.Fatal("window positions crossed a request boundary")
	}
}
