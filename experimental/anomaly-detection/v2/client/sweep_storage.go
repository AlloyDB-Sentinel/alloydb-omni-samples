package main

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"

	clientpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/client/proto"
	predictionpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/proto"
	"google.golang.org/protobuf/encoding/protojson"
)

func readTrial(dir string) (sweepMetrics, error) {
	b, err := os.ReadFile(filepath.Join(dir, "validation_evaluation.json"))
	if err != nil {
		return sweepMetrics{}, err
	}
	r := &clientpb.WindowEvaluationReport{}
	if err = protojson.Unmarshal(b, r); err != nil {
		return sweepMetrics{}, err
	}
	b, err = os.ReadFile(filepath.Join(dir, "validation_scores.json"))
	if err != nil {
		return sweepMetrics{}, err
	}
	s := &predictionpb.WindowScoreReport{}
	if err = protojson.Unmarshal(b, s); err != nil {
		return sweepMetrics{}, err
	}
	if r.GetTruePositives()+r.GetFalsePositives()+r.GetTrueNegatives()+r.GetFalseNegatives() != s.GetCompleteWindows() {
		return sweepMetrics{}, fmt.Errorf("inconsistent window counts in %s", dir)
	}
	return metricsFromReport(r, s), nil
}

func writeSweepResults(out string, rows []sweepRow, fprLimit float64) error {
	f, err := os.Create(filepath.Join(out, "results.csv"))
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	header := []string{"parameter", "value", "repeat", "directory", "tp", "fp", "tn", "fn", "complete_windows", "trailing_actions", "threshold"}
	if err = w.Write(append(header, metricNames...)); err != nil {
		f.Close()
		return err
	}
	for _, r := range rows {
		m := r.Metrics
		record := []string{r.Parameter, fmt.Sprint(r.Value), fmt.Sprint(r.Repeat), r.Directory, fmt.Sprint(m.TP), fmt.Sprint(m.FP), fmt.Sprint(m.TN), fmt.Sprint(m.FN), fmt.Sprint(m.CompleteWindows), fmt.Sprint(m.TrailingActions), fmt.Sprint(m.Threshold)}
		for _, v := range metricValues(m) {
			record = append(record, number(v))
		}
		if err = w.Write(record); err != nil {
			f.Close()
			return err
		}
	}
	w.Flush()
	err = w.Error()
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return plotSweep(out, rows, fprLimit)
}
