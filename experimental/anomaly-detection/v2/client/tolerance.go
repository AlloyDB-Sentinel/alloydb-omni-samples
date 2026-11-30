package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"

	predictionpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/proto"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// empiricalThreshold uses the existing nearest-rank calibration rule. At the
// endpoints the empirical 0th/100th percentile is the minimum/maximum score.
// Endpoint evaluation is offline: no change to the service's (0,1) API contract.
func empiricalThreshold(sorted []float64, p float64) (float64, error) {
	if len(sorted) < 2 || math.IsNaN(p) || math.IsInf(p, 0) || p < 0 || p > 1 {
		return 0, fmt.Errorf("require >=2 calibration scores and percentile in [0,1]")
	}
	index := int(math.Ceil(p*float64(len(sorted)))) - 1
	if index < 0 {
		index = 0
	}
	return sorted[index], nil
}
func toleranceFileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func runToleranceSweep(ctx context.Context, source, out string, points int, low, high, fprLimit float64) error {
	if points < 2 || math.IsNaN(low) || math.IsNaN(high) || low < 0 || high > 1 || low >= high {
		return fmt.Errorf("require points>=2 and 0<=tolerance_min<tolerance_max<=1")
	}
	source, err := filepath.Abs(source)
	if err != nil {
		return err
	}
	out, err = filepath.Abs(out)
	if err != nil {
		return err
	}
	readReport := func(name string) (*predictionpb.WindowScoreReport, error) {
		b, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			return nil, err
		}
		r := &predictionpb.WindowScoreReport{}
		if err = protojson.Unmarshal(b, r); err != nil {
			return nil, err
		}
		return r, nil
	}
	calibration, err := readReport("calibration_scores.json")
	if err != nil {
		return err
	}
	validation, err := readReport("validation_scores.json")
	if err != nil {
		return err
	}
	if calibration.HasThreshold() || !validation.HasThreshold() || len(calibration.GetWindows()) < 2 || calibration.GetCompleteWindows() != int64(len(calibration.GetWindows())) || calibration.GetWindowLength() != validation.GetWindowLength() || calibration.GetScoringVersion() != validation.GetScoringVersion() || !proto.Equal(calibration.GetScoringConfig(), validation.GetScoringConfig()) {
		return fmt.Errorf("source must contain compatible normal calibration and classified validation reports from one trial")
	}
	scores := make([]float64, len(calibration.GetWindows()))
	for i, w := range calibration.GetWindows() {
		v := w.GetScore()
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return fmt.Errorf("invalid calibration score")
		}
		scores[i] = v
	}
	sort.Float64s(scores)
	files := []string{"calibration_scores.json", "validation_scores.json", filepath.Join("validation", "logs.binproto")}
	hashes := map[string]string{}
	for _, file := range files {
		hash, err := toleranceFileHash(filepath.Join(source, file))
		if err != nil {
			return err
		}
		hashes[file] = hash
	}
	if err = os.MkdirAll(out, 0755); err != nil {
		return err
	}
	manifest := struct {
		Source      string            `json:"source_trial"`
		Points      int               `json:"points"`
		Min         float64           `json:"percentile_min"`
		Max         float64           `json:"percentile_max"`
		InputHashes map[string]string `json:"input_sha256"`
		Policy      string            `json:"policy"`
	}{source, points, low, high, hashes, "nearest-rank percentile of normal calibration scores; strict score > threshold; 0=min and 1=max; scoring model unchanged"}
	bytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(out, "tolerance.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("choose a fresh output directory: %w", err)
	}
	_, err = f.Write(bytes)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	rows := make([]sweepRow, 0, points)
	for i := 0; i < points; i++ {
		if err = ctx.Err(); err != nil {
			return err
		}
		percentile := low + (high-low)*float64(i)/float64(points-1)
		threshold, err := empiricalThreshold(scores, percentile)
		if err != nil {
			return err
		}
		report := proto.Clone(validation).(*predictionpb.WindowScoreReport)
		report.SetThreshold(threshold)
		for _, w := range report.GetWindows() {
			w.SetIsAnomalous(w.GetScore() > threshold)
		}
		evaluation, err := evaluateWindows(ctx, filepath.Join(source, "validation", "logs.binproto"), report)
		if err != nil {
			return err
		}
		dir := filepath.Join(out, fmt.Sprintf("point-%02d", i))
		if err = os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		if err = writeJSON(filepath.Join(dir, "scores.json"), report); err != nil {
			return err
		}
		if err = writeJSON(filepath.Join(dir, "evaluation.json"), evaluation); err != nil {
			return err
		}
		rows = append(rows, sweepRow{"calibration_percentile", percentile, 0, dir, metricsFromReport(evaluation, report)})
	}
	for file, hash := range hashes {
		after, err := toleranceFileHash(filepath.Join(source, file))
		if err != nil {
			return err
		}
		if after != hash {
			return fmt.Errorf("source changed during tolerance evaluation: %s", file)
		}
	}
	return writeSweepResults(out, rows, fprLimit)
}
