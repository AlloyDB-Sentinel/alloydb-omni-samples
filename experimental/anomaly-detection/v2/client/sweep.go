package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	clientpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/client/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
)

func runSweep(o options, parameters string, points, repeats int, fprLimit float64, timeout time.Duration) error {
	if points < 20 || repeats < 1 || math.IsNaN(fprLimit) || fprLimit < 0 || fprLimit > 1 || timeout <= 0 {
		return fmt.Errorf("require points>=20, repeats>=1, FPR limit in [0,1], and positive timeout")
	}
	if o.modelPath != "" || o.validationLogPath != "" {
		return fmt.Errorf("sweeps generate independent datasets; omit model_path and validation_log_path")
	}
	base, err := readExperiment(o.experimentPath)
	if err != nil {
		return err
	}
	if len(base.GetInjections()) == 0 && base.GetIndependentAnomalies() == nil {
		return fmt.Errorf("recall sweeps require labeled validation injections")
	}
	base = sweepBaseline(base)
	if err := applySweepControls(base, o); err != nil {
		return err
	}
	log.Printf("Sweep controls: max_n=%d, window=%d, percentile=%g", base.GetTrainingConfig().GetMaxN(), base.GetTrainingConfig().GetWindowLength(), base.GetCalibrationPercentile())
	names := strings.Split(parameters, ",")
	if parameters == "all" {
		names = []string{"window_length", "training_actions", "calibration_actions", "calibration_percentile", "standard_deviation_floor_count", "max_n"}
	}
	seen := map[string]bool{}
	grids := map[string][]float64{}
	for _, n := range names {
		if seen[n] {
			return fmt.Errorf("duplicate parameter %s", n)
		}
		seen[n] = true
		values, err := sweepValues(n, points)
		if n == "window_length" {
			values, err = sweepValuesWithControl(n, points, float64(base.GetTrainingConfig().GetWindowLength()))
		}
		if n == "calibration_percentile" {
			values, err = sweepValuesWithControl(n, points, base.GetCalibrationPercentile())
		}
		if err != nil {
			return err
		}
		if n == "window_length" && (o.sweepWindowMin != 0 || o.sweepWindowMax != 0) {
			values, err = linearWindowGrid(o.sweepWindowMin, o.sweepWindowMax, points)
			if err != nil {
				return err
			}
		}
		if n == "max_n" {
			max := o.sweepMaxN
			if max == 0 {
				max = 3
			}
			if max < 1 || max > common.MaxNGramOrder {
				return fmt.Errorf("sweep_max_n must be in [1,10]")
			}
			values = make([]float64, max)
			for i := range values {
				values[i] = float64(i + 1)
			}
		}
		for _, value := range values {
			trial := proto.Clone(base).(*clientpb.MarkovExperimentConfig)
			setSweepValue(trial, n, value)
			if trial.GetTrainingConfig().GetWindowLength() < trial.GetTrainingConfig().GetMaxN() {
				return fmt.Errorf("%s=%g requires window_length >= max_n", n, value)
			}
		}
		grids[n] = values
	}
	if o.sweepValidationSeed != 0 {
		base.SetValidationSeed(o.sweepValidationSeed)
	}
	if o.sweepAnomalyProportion != nil {
		if base.GetIndependentAnomalies() == nil {
			return fmt.Errorf("sweep_anomaly_proportion requires independent anomaly generation")
		}
		base.GetIndependentAnomalies().SetAnomalyProportion(*o.sweepAnomalyProportion)
	}
	if o.sweepValidationActions != 0 {
		if o.sweepValidationActions < 1 {
			return fmt.Errorf("sweep_validation_actions must be positive")
		}
		if len(base.GetInjections()) > 0 {
			return fmt.Errorf("validation size override requires independent anomaly generation")
		}
		base.SetValidationActions(o.sweepValidationActions)
		if err := validateExperimentInjections(base); err != nil {
			return err
		}
	}
	if err := validateIndependentAnomalies(base); err != nil {
		return err
	}
	if base.GetValidationSeed() == base.GetTrainingSeed() || base.GetValidationSeed() == base.GetCalibrationSeed() {
		return fmt.Errorf("validation seed must differ from training and calibration seeds")
	}
	out, err := filepath.Abs(o.outputDir)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0755); err != nil {
		return err
	}
	manifest := filepath.Join(out, "sweep.json")
	baselineBytes, err := (proto.MarshalOptions{Deterministic: true}).Marshal(base)
	if err != nil {
		return err
	}
	graphBytes, err := os.ReadFile(base.GetGeneratorConfigPath())
	if err != nil {
		return err
	}
	spec := struct {
		Experiment                string
		Parameters                []string
		Points, Repeats           int
		FPRLimit                  float64
		Baseline, GeneratorConfig []byte
		Grids                     map[string][]float64
	}{o.experimentPath, names, points, repeats, fprLimit, baselineBytes, graphBytes, grids}
	specBytes, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	if previous, e := os.ReadFile(manifest); e == nil {
		if string(previous) != string(specBytes) {
			return fmt.Errorf("output contains a different sweep; choose another output_dir")
		}
	} else if !os.IsNotExist(e) {
		return e
	} else if err = os.WriteFile(manifest, specBytes, 0644); err != nil {
		return err
	}

	workers := o.sweepWorkers
	if workers == 0 {
		workers = 1
	}
	if workers < 1 || workers > 8 {
		return fmt.Errorf("sweep_workers must be in [1,8]")
	}
	tasks := make(chan sweepTask)
	type result struct {
		row sweepRow
		err error
	}
	results := make(chan result, workers)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range tasks {
				if ctx.Err() != nil {
					return
				}
				row, err := executeSweepTrial(ctx, o, base, out, task, timeout)
				results <- result{row, err}
				if err != nil {
					return
				}
			}
		}()
	}
	go func() {
		defer close(tasks)
		for _, name := range names {
			for index, value := range grids[name] {
				for repeat := 0; repeat < repeats; repeat++ {
					select {
					case tasks <- sweepTask{name, value, index, repeat}:
					case <-ctx.Done():
						return
					}
				}
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()
	var rows []sweepRow
	var firstErr error
	for result := range results {
		if firstErr != nil {
			continue
		}
		if result.err != nil {
			firstErr = result.err
			cancel()
			continue
		}
		rows = append(rows, result.row)
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].Parameter != rows[j].Parameter {
				return rows[i].Parameter < rows[j].Parameter
			}
			if rows[i].Value != rows[j].Value {
				return rows[i].Value < rows[j].Value
			}
			return rows[i].Repeat < rows[j].Repeat
		})
		if err = writeSweepResults(out, rows, fprLimit); err != nil {
			firstErr = err
			cancel()
		}
	}
	return firstErr
}

type sweepTask struct {
	name          string
	value         float64
	index, repeat int
}

func executeSweepTrial(ctx context.Context, o options, base *clientpb.MarkovExperimentConfig, out string, task sweepTask, timeout time.Duration) (sweepRow, error) {
	dir := filepath.Join(out, task.name, fmt.Sprintf("point-%02d-repeat-%02d", task.index, task.repeat))
	c := proto.Clone(base).(*clientpb.MarkovExperimentConfig)
	setSweepValue(c, task.name, task.value)
	c.SetTrainingSeed(base.GetTrainingSeed() + int64(task.repeat)*1000)
	c.SetCalibrationSeed(base.GetCalibrationSeed() + int64(task.repeat)*1000)
	c.SetValidationSeed(base.GetValidationSeed() + int64(task.repeat)*1000)
	saved, e := os.ReadFile(filepath.Join(dir, "experiment.textproto"))
	if e == nil {
		previous := &clientpb.MarkovExperimentConfig{}
		if prototext.Unmarshal(saved, previous) != nil || !proto.Equal(previous, c) {
			return sweepRow{}, fmt.Errorf("config changed for %s; use a fresh output directory", dir)
		}
	}
	m, e := readTrial(dir)
	if e != nil {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return sweepRow{}, err
		}
		configPath := filepath.Join(dir, "input.textproto")
		if err := os.WriteFile(configPath, []byte(prototext.Format(c)), 0644); err != nil {
			return sweepRow{}, err
		}
		trial := o
		trial.experimentPath = configPath
		trial.outputDir = dir
		log.Printf("SWEEP %s=%g repeat=%d (%d total actions)", task.name, task.value, task.repeat, c.GetTrainingActions()+c.GetCalibrationActions()+c.GetValidationActions())
		trialCtx, cancel := context.WithTimeout(ctx, timeout)
		err := run(trialCtx, trial)
		cancel()
		if err != nil {
			return sweepRow{}, fmt.Errorf("%s=%g repeat=%d: %w", task.name, task.value, task.repeat, err)
		}
		m, err = readTrial(dir)
		if err != nil {
			return sweepRow{}, err
		}
	} else {
		log.Printf("Resuming completed %s=%g repeat=%d", task.name, task.value, task.repeat)
	}
	return sweepRow{task.name, task.value, task.repeat, dir, m}, nil
}
