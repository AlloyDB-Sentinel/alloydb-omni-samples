package service

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/proto"
)

func TestNGramActionTypesAcrossTrainingCalibrationAndPrediction(t *testing.T) {
	model := histogramBaseline(t, []string{
		"DELETE FROM sessions WHERE id = %v",
		"SELECT 1",
		"UPDATE documents SET body = %v",
		"delete from audit_events where id = %v",
		"SELECT COUNT(*) FROM orders",
		"UPDATE products SET stock = %v",
	}, 3, 3)
	entries := model.GetNgramHistogram().GetModelData().GetHistograms()[0].GetEntries()
	if len(entries) != 3 {
		t.Fatalf("expected three action types, got %v", entries)
	}
	for i, want := range []string{"DELETE", "SELECT", "UPDATE"} {
		if !reflect.DeepEqual(entries[i].GetActions(), []string{want}) || entries[i].GetCount() != 4 {
			t.Fatalf("wrong learned action: %v", entries[i])
		}
	}
	alternate := []string{
		"/* new table */ delete from orders where customer_id = %v",
		"SELECT * FROM previously_unseen_table",
		"WITH c AS (SELECT 1) UPDATE inventory SET stock = %v",
	}
	scorer, err := NewNGramWindowScorer(model)
	if err != nil {
		t.Fatal(err)
	}
	input := append([]string(nil), alternate...)
	score, err := scorer.Score(input)
	if err != nil || score.GetScore() != 0 {
		t.Fatalf("same action sequence with different SQL must score zero: %v, %v", score, err)
	}
	if !reflect.DeepEqual(input, alternate) {
		t.Fatal("scoring changed caller's SQL")
	}
	for _, order := range score.GetOrderScores() {
		if order.GetUnknownOccurrences() != 0 {
			t.Fatal("familiar action types were treated as unknown")
		}
	}
	path := filepath.Join(t.TempDir(), "calibration.binproto")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for repeat := 0; repeat < 2; repeat++ {
		for _, sql := range alternate {
			e := &modelpb.AuditLogEntry{}
			e.SetNormalizedQueryTemplate(sql)
			if _, err := protodelim.MarshalTo(f, e); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := scorer.ScoreFile(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	for _, window := range report.GetWindows() {
		if window.GetScore() != 0 {
			t.Fatal("file scoring used different tokens")
		}
	}
	calibrated, err := FitNGramCalibration(model, report, .9975)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewNGramScoringModel(calibrated)
	if err != nil {
		t.Fatal(err)
	}
	for i, sql := range alternate {
		e := &modelpb.AuditLogEntry{}
		e.SetNormalizedQueryTemplate(sql)
		finding := adapter.Predict(e)
		if finding.GetIsAnomalousPredict() {
			t.Fatal("adapter flagged a SQL-only variation")
		}
		if finding.GetNormalizedQueryTemplate() != sql {
			t.Fatal("finding lost original SQL")
		}
		if i == 0 && !reflect.DeepEqual(adapter.buffer, []string{"DELETE"}) {
			t.Fatalf("adapter did not buffer action type: %v", adapter.buffer)
		}
	}
	changed, err := scorer.Score([]string{"DROP TABLE sessions", "SELECT 1", "UPDATE t SET x=1"})
	if err != nil || changed.GetScore() <= 0 {
		t.Fatal("actual action-type change was lost")
	}
	legacy := proto.Clone(model).(*modelpb.Model)
	legacy.GetNgramHistogram().GetModelData().GetHistograms()[0].GetEntries()[0].SetActions([]string{"DELETE FROM sessions"})
	if _, err := NewNGramWindowScorer(legacy); err == nil || !strings.Contains(err.Error(), "retrain") {
		t.Fatalf("legacy template model must require retraining, got %v", err)
	}
	calibrated.GetNgramHistogram().GetCalibration().SetScoringVersion("variance_rms_v1")
	if _, err := NewNGramWindowScorer(calibrated); err == nil {
		t.Fatal("accepted obsolete calibration")
	}
}
