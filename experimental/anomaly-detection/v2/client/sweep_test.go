package main

import (
	"encoding/csv"
	"fmt"
	clientpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/client/proto"
	predictionpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/proto"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSweepMetricsAndUndefinedRatios(t *testing.T) {
	r := &clientpb.WindowEvaluationReport{}
	r.SetTruePositives(8)
	r.SetFalsePositives(5)
	r.SetTrueNegatives(85)
	r.SetFalseNegatives(2)
	r.SetScoredSegments(6)
	r.SetDetectedSegments(5)
	s := &predictionpb.WindowScoreReport{}
	s.SetCompleteWindows(100)
	m := metricsFromReport(r, s)
	for _, tc := range []struct {
		got  *float64
		want float64
	}{{m.Precision, 8.0 / 13}, {m.Recall, .8}, {m.Accuracy, .93}, {m.FPR, 5.0 / 90}, {m.F2, 40.0 / 53}, {m.SegmentRecall, 5.0 / 6}} {
		if tc.got == nil || math.Abs(*tc.got-tc.want) > 1e-12 {
			t.Fatalf("got %v, want %g", tc.got, tc.want)
		}
	}
	empty := metricsFromReport(&clientpb.WindowEvaluationReport{}, s)
	if empty.Precision != nil || empty.Recall != nil || empty.Accuracy != nil {
		t.Fatal("undefined ratios must not become zero")
	}
}
func TestSweepGridAndScaledInjectionConditions(t *testing.T) {
	for _, name := range []string{"window_length", "training_actions", "calibration_actions", "calibration_percentile", "standard_deviation_floor_count"} {
		values, err := sweepValues(name, 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(values) != 20 {
			t.Fatal("must have twenty settings")
		}
		for i, v := range values {
			if i > 0 && v <= values[i-1] {
				t.Fatal("settings must be distinct and increasing")
			}
		}
	}
	base, err := readExperiment("configs/standard_user.textproto")
	if err != nil {
		t.Fatal(err)
	}
	c := sweepBaseline(base)
	if c.GetTrainingActions()+c.GetCalibrationActions()+c.GetValidationActions() != 1000000 {
		t.Fatal("wrong baseline record count")
	}
	if err = validateExperimentInjections(c); err != nil {
		t.Fatal(err)
	}
	if c.GetIndependentAnomalies() == nil {
		t.Fatal("sweep lost independent validation mode")
	}
	var anomalous int64
	for _, chunk := range randomAnomalySchedule(c.GetValidationActions(), c.GetIndependentAnomalies().GetChunkActions(), 44) {
		anomalous += chunk.Length
	}
	if anomalous != 2000 {
		t.Fatal("sweep must preserve exactly 1% anomalous actions")
	}
	for i, s := range c.GetInjections() {
		original := base.GetInjections()[i]
		if math.Abs(float64(s.GetNumActions())/200000-float64(original.GetNumActions())/30000) > 1.0/200000 {
			t.Fatal("injection prevalence changed")
		}
	}
	if base.GetValidationActions() != 30000 {
		t.Fatal("baseline input mutated")
	}
}
func TestSweepAggregationUsesSeedVariability(t *testing.T) {
	a, b := .6, .8
	points := aggregate([]sweepRow{{Parameter: "window_length", Value: 300, Metrics: sweepMetrics{Recall: &a}}, {Parameter: "window_length", Value: 300, Metrics: sweepMetrics{Recall: &b}}})["window_length"]
	p := points[0]
	if p.N[1] != 2 || math.Abs(p.Means[1]-.7) > 1e-12 || math.Abs(p.SD[1]-math.Sqrt(.02)) > 1e-12 {
		t.Fatalf("unexpected aggregation: %+v", p)
	}
	if p.N[0] != 0 {
		t.Fatal("undefined precision must not be averaged as zero")
	}
}

// Sweeps render incrementally, including the first fractional floor value.
func TestSweepPlotSingleFractionalLogPoint(t *testing.T) {
	recall := .8
	rows := []sweepRow{{Parameter: "standard_deviation_floor_count", Value: .1, Metrics: sweepMetrics{Recall: &recall}}}
	if err := plotSweep(t.TempDir(), rows, .05); err != nil {
		t.Fatal(err)
	}
}

func TestLinearWindowGrid(t *testing.T) {
	values, err := linearWindowGrid(20, 500, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 20 || values[0] != 20 || values[19] != 500 {
		t.Fatal("wrong grid endpoints")
	}
	for i := 1; i < len(values); i++ {
		if values[i]-values[i-1] < 25 || values[i]-values[i-1] > 26 {
			t.Fatal("expected evenly spaced integer windows")
		}
	}
	if _, err = linearWindowGrid(20, 25, 20); err == nil {
		t.Fatal("accepted duplicate grid settings")
	}
}

// Synthetic cached reports exercise concurrent scheduling and single-writer
// aggregation without running generation or making service calls.
func TestParallelSweepResume(t *testing.T) {
	config, err := readExperiment("configs/standard_user.textproto")
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	config.SetGeneratorConfigPath(filepath.Join(root, config.GetGeneratorConfigPath()))
	dir := t.TempDir()
	input := filepath.Join(dir, "input.textproto")
	if err = os.WriteFile(input, []byte(prototext.Format(config)), 0644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "results")
	values, err := linearWindowGrid(20, 500, 20)
	if err != nil {
		t.Fatal(err)
	}
	base := sweepBaseline(config)
	for index, value := range values {
		for repeat := 0; repeat < 2; repeat++ {
			c := proto.Clone(base).(*clientpb.MarkovExperimentConfig)
			setSweepValue(c, "window_length", value)
			c.SetTrainingSeed(base.GetTrainingSeed() + int64(repeat)*1000)
			c.SetCalibrationSeed(base.GetCalibrationSeed() + int64(repeat)*1000)
			c.SetValidationSeed(base.GetValidationSeed() + int64(repeat)*1000)
			trial := filepath.Join(out, "window_length", fmt.Sprintf("point-%02d-repeat-%02d", index, repeat))
			if err = os.MkdirAll(trial, 0755); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(trial, "experiment.textproto"), []byte(prototext.Format(c)), 0644); err != nil {
				t.Fatal(err)
			}
			r := &clientpb.WindowEvaluationReport{}
			r.SetTruePositives(1)
			r.SetTrueNegatives(9)
			scores := &predictionpb.WindowScoreReport{}
			scores.SetCompleteWindows(10)
			if err = writeJSON(filepath.Join(trial, "validation_evaluation.json"), r); err != nil {
				t.Fatal(err)
			}
			if err = writeJSON(filepath.Join(trial, "validation_scores.json"), scores); err != nil {
				t.Fatal(err)
			}
		}
	}
	o := options{experimentPath: input, outputDir: out, sweepWindowMin: 20, sweepWindowMax: 500, sweepWorkers: 4}
	if err = runSweep(o, "window_length", 20, 2, .05, time.Second); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(out, "results.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 41 {
		t.Fatalf("expected exactly 40 trials, got %d", len(rows)-1)
	}
	seen := map[string]bool{}
	for _, row := range rows[1:] {
		key := row[1] + ":" + row[2]
		if seen[key] {
			t.Fatal("duplicate trial", key)
		}
		seen[key] = true
	}
}

func TestCustomSweepControlsStayFixed(t *testing.T) {
	config, err := readExperiment("configs/standard_user.textproto")
	if err != nil {
		t.Fatal(err)
	}
	window, percentile := 240, .97
	base := sweepBaseline(config)
	if err := applySweepControls(base, options{sweepBaselineMaxN: 7, sweepBaselineWindow: &window, sweepBaselinePercentile: &percentile}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		value         float64
		order, window int32
		percentile    float64
	}{
		{"baseline", 1, 7, 240, .97},
		{"max_n", 10, 10, 240, .97},
		{"window_length", 200, 7, 200, .97},
		{"calibration_percentile", .96, 7, 240, .96},
	} {
		trial := proto.Clone(base).(*clientpb.MarkovExperimentConfig)
		setSweepValue(trial, tc.name, tc.value)
		if trial.GetTrainingConfig().GetMaxN() != tc.order || trial.GetTrainingConfig().GetWindowLength() != tc.window || trial.GetCalibrationPercentile() != tc.percentile {
			t.Fatalf("%s changed a fixed control: %v", tc.name, trial)
		}
	}
	for _, tc := range []struct {
		name    string
		control float64
	}{{"window_length", 240}, {"window_length", 30}, {"calibration_percentile", .97}, {"calibration_percentile", .9}, {"calibration_percentile", .9999}} {
		grid, err := sweepValuesWithControl(tc.name, 20, tc.control)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for i, v := range grid {
			if v == tc.control {
				found = true
			}
			if i > 0 && v <= grid[i-1] {
				t.Fatal("grid not strictly increasing")
			}
		}
		if !found {
			t.Fatalf("grid omits custom control %g", tc.control)
		}
	}
	for _, p := range []float64{0, 1, math.NaN(), math.Inf(1)} {
		if applySweepControls(proto.Clone(base).(*clientpb.MarkovExperimentConfig), options{sweepBaselinePercentile: &p}) == nil {
			t.Fatalf("accepted percentile %g", p)
		}
	}
	short := 6
	if applySweepControls(base, options{sweepBaselineMaxN: 7, sweepBaselineWindow: &short}) == nil {
		t.Fatal("accepted window shorter than max_n")
	}
}
