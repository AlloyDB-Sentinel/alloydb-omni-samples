package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	training "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/training_service/service"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/proto"
)

// Compare SQL parsing against an independently specified action stream, through
// training, file calibration, file scoring and the per-action prediction adapter.
func TestParserPipelineMatchesAtomicActions(t *testing.T) {
	const length = 1000
	templates := []string{
		"SELECT * FROM orders WHERE id=%v",
		"SELECT COUNT(*) FROM documents",
		"UPDATE inventory SET stock=%v",
		"WITH old AS (SELECT 1) DELETE FROM sessions WHERE id=%v",
	}
	tokens := []string{"SELECT", "SELECT", "UPDATE", "DELETE"}
	train := func(sql bool) *modelpb.Model {
		trainer, err := training.NewNGramHistogramTrainer(7, length)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 20000; i++ {
			action := tokens[i%4]
			if sql {
				action = templates[i%4]
			}
			trainer.Count(common.ExtractedLogFeatures{QueryTemplate: action})
		}
		return trainer.BuildModel()
	}
	sqlModel, tokenModel := train(true), train(false)
	if !proto.Equal(sqlModel.GetNgramHistogram(), tokenModel.GetNgramHistogram()) {
		t.Fatal("SQL changed trained histogram statistics")
	}
	write := func(name string, count int, sql, attacks bool) string {
		path := filepath.Join(t.TempDir(), name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for i := 0; i < count; i++ {
			k := i % 4
			// Familiar action, different proportions: one all-UPDATE action window.
			if attacks && i >= 10000 && i < 11000 {
				k = 2
			}
			a := tokens[k]
			if sql {
				a = templates[k]
			}
			e := &modelpb.AuditLogEntry{}
			e.SetNormalizedQueryTemplate(a)
			e.SetTimestampMs(int64(i * i))
			if _, err := protodelim.MarshalTo(f, e); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	ctx := context.Background()
	sqlScorer, err := NewNGramWindowScorer(sqlModel)
	if err != nil {
		t.Fatal(err)
	}
	tokenScorer, err := NewNGramWindowScorer(tokenModel)
	if err != nil {
		t.Fatal(err)
	}
	sqlCal, err := sqlScorer.ScoreFile(ctx, write("sql-cal.binproto", 10000, true, false))
	if err != nil {
		t.Fatal(err)
	}
	tokenCal, err := tokenScorer.ScoreFile(ctx, write("token-cal.binproto", 10000, false, false))
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(sqlCal, tokenCal) {
		t.Fatal("SQL changed calibration scores")
	}
	calibrated, err := FitNGramCalibration(sqlModel, sqlCal, .99)
	if err != nil {
		t.Fatal(err)
	}
	scored, err := NewNGramWindowScorer(calibrated)
	if err != nil {
		t.Fatal(err)
	}
	sqlPath := write("sql-validation.binproto", 20013, true, true)
	sqlReport, err := scored.ScoreFile(ctx, sqlPath)
	if err != nil {
		t.Fatal(err)
	}
	tokenReport, err := scored.ScoreFile(ctx, write("token-validation.binproto", 20013, false, true))
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(sqlReport, tokenReport) {
		t.Fatal("SQL changed window scores, positions or decisions")
	}
	if sqlReport.GetCompleteWindows() != 20 || sqlReport.GetTrailingActions() != 13 {
		t.Fatal("windows no longer count actions")
	}
	adapter, err := NewNGramScoringModel(calibrated)
	if err != nil {
		t.Fatal(err)
	}
	completed, anomalous := 0, 0
	err = common.IngestBinProtoStream(ctx, sqlPath, func(e *modelpb.AuditLogEntry) error {
		finding := adapter.Predict(e)
		if err := adapter.TakeLastScoreError(); err != nil {
			return err
		}
		if finding.GetWindowComplete() {
			want := sqlReport.GetWindows()[completed]
			if finding.GetWindowScore() != want.GetScore() || finding.GetIsAnomalousPredict() != want.GetIsAnomalous() || finding.GetWindowStartAction() != want.GetStartAction() || finding.GetWindowEndAction() != want.GetEndAction() {
				t.Fatal("adapter disagrees with file scoring")
			}
			completed++
			if finding.GetIsAnomalousPredict() {
				anomalous++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if completed != 20 || anomalous != 1 {
		t.Fatalf("completed=%d anomalous=%d, want 20 and 1", completed, anomalous)
	}
	t.Logf("SQL and atomic inputs match: 20000 training actions, 10000 calibration actions, 20013 validation actions; 20 windows, 13 trailing actions, one injected UPDATE-heavy window detected")
}

func TestParserErrorsReachScoringCallers(t *testing.T) {
	baseline := histogramBaseline(t, []string{"SELECT", "DELETE"}, 1, 2)
	scorer, err := NewNGramWindowScorer(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scorer.Score([]string{"SELECT 1", "DELETE FROM"}); err == nil {
		t.Fatal("scorer accepted malformed SQL")
	}
	path := filepath.Join(t.TempDir(), "invalid.binproto")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	entry := scorerErrEntry("DELETE FROM")
	if _, err := protodelim.MarshalTo(f, entry); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := scorer.ScoreFile(context.Background(), path); err == nil {
		t.Fatal("file scorer accepted malformed SQL")
	}
	model, err := NewNGramScoringModel(baseline)
	if err != nil {
		t.Fatal(err)
	}
	model.Predict(scorerErrEntry("SELECT 1"))
	finding := model.Predict(scorerErrEntry("DELETE FROM"))
	if finding.GetWindowComplete() || model.TakeLastScoreError() == nil || len(model.buffer) != 0 {
		t.Fatal("parser error must surface and reset pending window")
	}
	if model.TakeLastScoreError() != nil {
		t.Fatal("parser error was not consumed")
	}
}
