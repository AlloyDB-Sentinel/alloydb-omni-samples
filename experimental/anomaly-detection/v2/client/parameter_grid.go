package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	clientpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/client/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	scorer "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/service"
	trainer "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/training_service/service"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
)

func gridGenerateInputs(ctx context.Context, o options, c *clientpb.MarkovExperimentConfig, shared, manifest string, normalBytes []byte) error {
	done, err := gridDone(shared, manifest)
	if err != nil {
		return err
	}
	if done {
		log.Printf("GRID shared input streams verified; resuming")
		return nil
	}
	if err = os.MkdirAll(shared, 0755); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(shared, "generator_config.textproto"), normalBytes, 0644); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(shared, "experiment.textproto"), []byte(prototext.Format(c)), 0644); err != nil {
		return err
	}
	alphabetSnapshots := []string{}
	for i, path := range c.GetIndependentAnomalies().GetAlphabetConfigPaths() {
		data, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		name := fmt.Sprintf("anomaly-alphabet-%02d.textproto", i)
		if e = os.WriteFile(filepath.Join(shared, name), data, 0644); e != nil {
			return e
		}
		alphabetSnapshots = append(alphabetSnapshots, name)
	}
	for _, stage := range []struct {
		name        string
		count, seed int64
	}{{"training", c.GetTrainingActions(), c.GetTrainingSeed()}, {"calibration", c.GetCalibrationActions(), c.GetCalibrationSeed()}} {
		log.Printf("GRID generating shared %s: %d actions", stage.name, stage.count)
		cmd := exec.CommandContext(ctx, o.generatorBin, "--config_file="+filepath.Join(shared, "generator_config.textproto"), "--output_dir="+filepath.Join(shared, stage.name), fmt.Sprintf("--num_logs=%d", stage.count), fmt.Sprintf("--seed=%d", stage.seed), fmt.Sprintf("--start_time_ms=%d", c.GetStartTimeMs()))
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err = cmd.Run(); err != nil {
			return err
		}
	}
	log.Printf("GRID generating shared validation: %d actions", c.GetValidationActions())
	if _, err = generateIndependentValidation(ctx, o, c, shared, filepath.Join(shared, "training", "logs.binproto")); err != nil {
		return err
	}
	if c.GetIndependentAnomalies().GetMatchTrainingUnigrams() {
		alphabetSnapshots = append(alphabetSnapshots, "validation/anomaly_unigrams.json")
	}
	return gridMark(shared, manifest, append([]string{"generator_config.textproto", "experiment.textproto", "training/logs.binproto", "calibration/logs.binproto", "validation/logs.binproto", "validation/schedule.json", "validation/anomaly_generator.textproto"}, alphabetSnapshots...))
}

func runParameterGrid(ctx context.Context, o options) error {
	windows, err := gridInts(o.gridWindows)
	if err != nil {
		return err
	}
	orders, err := gridInts(o.gridOrders)
	if err != nil {
		return err
	}
	percentiles, err := gridPercentiles(o.gridPercentiles)
	if err != nil {
		return err
	}
	maxW, maxN := windows[len(windows)-1], orders[len(orders)-1]
	if o.gridProfile == "" || filepath.Base(o.gridProfile) != o.gridProfile || o.gridProfile == "." || o.gridProfile == ".." || maxN > common.MaxNGramOrder || windows[0] < maxN || o.gridTrainingWindows < 2 || o.gridCalibrationWindows < 2 || o.gridSeedGroup < 0 || o.gridValidationActions < int64(maxW) {
		return fmt.Errorf("invalid grid settings")
	}
	c, err := readExperiment(o.experimentPath)
	if err != nil {
		return err
	}
	if c.GetIndependentAnomalies() == nil {
		return fmt.Errorf("grid requires independent synthetic anomalies")
	}
	c.GetTrainingConfig().SetMaxN(int32(maxN))
	c.GetTrainingConfig().SetWindowLength(int32(maxW))
	c.SetTrainingActions(int64(maxW) * int64(o.gridTrainingWindows))
	c.SetCalibrationActions(int64(maxW) * int64(o.gridCalibrationWindows))
	c.SetValidationActions(o.gridValidationActions)
	c.SetTrainingSeed(42 + int64(o.gridSeedGroup)*1000)
	c.SetCalibrationSeed(43 + int64(o.gridSeedGroup)*1000)
	c.SetValidationSeed(44 + int64(o.gridSeedGroup)*1000)
	c.GetIndependentAnomalies().SetAnomalyProportion(o.gridAnomalyProportion)
	if err = gridApplyAnomalyOverride(c, o); err != nil {
		return err
	}
	if err = validateIndependentAnomalies(c); err != nil {
		return err
	}
	normalBytes, err := os.ReadFile(c.GetGeneratorConfigPath())
	if err != nil {
		return err
	}
	normal := &genpb.QueryTemplateConfigs{}
	if err = prototext.Unmarshal(normalBytes, normal); err != nil {
		return err
	}
	if normal.GetMarkovSampling() == nil || len(normal.GetMarkovSampling().GetInjections()) != 0 || normal.GetMarkovSampling().HasAutoInjection() {
		return fmt.Errorf("grid requires plain uninjected normal profile")
	}
	for _, n := range normal.GetMarkovSampling().GetNodes() {
		if n.GetTemplate().GetIsGroundTruthAnomalous() {
			return fmt.Errorf("normal template is anomalous")
		}
	}
	root, err := filepath.Abs(o.outputDir)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Join(root, "manifests"), 0755); err != nil {
		return err
	}
	spec := map[string]any{"version": "grid_v1", "profile": o.gridProfile, "seed_group": o.gridSeedGroup, "windows": windows, "max_orders": orders, "percentiles": percentiles, "calibration_windows_per_setting": o.gridCalibrationWindows, "minimum_training_windows": o.gridTrainingWindows, "training_actions": c.GetTrainingActions(), "maximum_calibration_actions": c.GetCalibrationActions(), "validation_actions": c.GetValidationActions(), "training_seed": c.GetTrainingSeed(), "calibration_seed": c.GetCalibrationSeed(), "validation_seed": c.GetValidationSeed(), "anomaly_proportion": o.gridAnomalyProportion, "normal_profile_sha256": gridDigest(normalBytes), "runner_fingerprint": o.gridFingerprint, "experiment": prototext.Format(c)}
	alphabetHashes := map[string]string{}
	for _, path := range c.GetIndependentAnomalies().GetAlphabetConfigPaths() {
		h, e := gridHash(path)
		if e != nil {
			return e
		}
		alphabetHashes[path] = h
	}
	spec["anomaly_alphabet_sha256"] = alphabetHashes
	specBytes, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	manifest := gridDigest(specBytes)
	manifestPath := filepath.Join(root, "manifests", o.gridProfile+".json")
	if old, e := os.ReadFile(manifestPath); e == nil {
		if string(old) != string(specBytes) {
			return fmt.Errorf("grid config changed; choose a fresh output directory")
		}
	} else if !os.IsNotExist(e) {
		return e
	} else if err = gridAtomic(manifestPath, specBytes); err != nil {
		return err
	}
	log.Printf("GRID %s seed group %d: %d batches, %d result rows", o.gridProfile, o.gridSeedGroup, len(windows), len(windows)*len(orders)*len(percentiles))
	pending := []int{}
	for _, width := range windows {
		dir := filepath.Join(root, "batches", o.gridProfile, fmt.Sprintf("window-%04d", width))
		done, e := gridDone(dir, manifest)
		if e != nil {
			return e
		}
		if !done {
			pending = append(pending, width)
		}
	}
	if len(pending) == 0 {
		log.Printf("GRID all completed batches verified")
		return gridMerge(root)
	}
	shared := filepath.Join(root, "inputs", o.gridProfile)
	if err = gridGenerateInputs(ctx, o, c, shared, manifest, normalBytes); err != nil {
		return err
	}
	trainers := map[int]*trainer.NGramHistogramTrainer{}
	references := map[int]*trainer.NGramHistogramTrainer{}
	for _, width := range pending {
		t, e := trainer.NewNGramHistogramTrainer(maxN, width)
		if e != nil {
			return e
		}
		trainers[width] = t
		if width == windows[0] || width == maxW {
			ref, e := trainer.NewNGramHistogramTrainer(orders[0], width)
			if e != nil {
				return e
			}
			references[width] = ref
		}
	}
	log.Printf("GRID fitting shared training stream once: %d actions", c.GetTrainingActions())
	var trained int64
	err = common.IngestBinProtoStream(ctx, filepath.Join(shared, "training", "logs.binproto"), func(e *modelpb.AuditLogEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if common.ActionType(e.GetNormalizedQueryTemplate()) == "" || e.GetIsGroundTruthAnomalous() {
			return fmt.Errorf("invalid normal training action")
		}
		f, err := common.Extract(e)
		if err != nil {
			return err
		}
		for _, t := range trainers {
			t.Count(f)
		}
		for _, t := range references {
			t.Count(f)
		}
		trained++
		return nil
	})
	if err != nil {
		return err
	}
	if trained != c.GetTrainingActions() {
		return fmt.Errorf("training count mismatch")
	}
	for _, width := range pending {
		dir := filepath.Join(root, "batches", o.gridProfile, fmt.Sprintf("window-%04d", width))
		if err = os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		log.Printf("GRID scoring window %d: %d calibration windows", width, o.gridCalibrationWindows)
		model := trainers[width].BuildModel()
		models := map[int]*scorer.NGramWindowScorer{}
		for _, order := range orders {
			m, e := gridModelOrder(model, order)
			if e != nil {
				return e
			}
			if ref := references[width]; ref != nil && order == orders[0] {
				if !proto.Equal(m.GetNgramHistogram().GetModelData(), ref.BuildModel().GetNgramHistogram().GetModelData()) {
					return fmt.Errorf("order-prefix training reuse failed independent check")
				}
			}
			s, e := scorer.NewNGramWindowScorerWithConfig(m, c.GetScoringConfig())
			if e != nil {
				return e
			}
			models[order] = s
			b, e := proto.Marshal(m)
			if e != nil {
				return e
			}
			if err = gridAtomic(filepath.Join(dir, fmt.Sprintf("histogram-max-%d.bin", order)), b); err != nil {
				return err
			}
		}
		limit := int64(width) * int64(o.gridCalibrationWindows)
		cal, _, _, calCount, e := gridScoreFile(ctx, filepath.Join(shared, "calibration", "logs.binproto"), limit, width, models, true)
		if e != nil {
			return e
		}
		val, labels, anomalies, valCount, e := gridScoreFile(ctx, filepath.Join(shared, "validation", "logs.binproto"), 0, width, models, false)
		if e != nil {
			return e
		}
		if valCount != c.GetValidationActions() {
			return fmt.Errorf("validation count mismatch")
		}
		budget, e := independentAnomalyBudget(c)
		if e != nil || anomalies != budget {
			return fmt.Errorf("anomaly budget mismatch")
		}
		cache := gridScoreCache{Window: width, CalibrationActions: calCount, ValidationActions: valCount, TrailingActions: valCount % int64(width), AnomalousActions: anomalies, ExpectedAnomalous: labels, Orders: map[int]gridOrderScores{}}
		for _, order := range orders {
			if len(cal[order]) != o.gridCalibrationWindows || len(val[order]) != len(labels) {
				return fmt.Errorf("score count mismatch")
			}
			cache.Orders[order] = gridOrderScores{cal[order], val[order]}
		}
		if err = gridJSON(filepath.Join(dir, "score_cache.json"), cache); err != nil {
			return err
		}
		if err = gridWriteResults(dir, o.gridProfile, o.gridSeedGroup, width, orders, percentiles, cache); err != nil {
			return err
		}
		artifacts := []string{"score_cache.json", "results.csv", "verification.json"}
		for _, order := range orders {
			artifacts = append(artifacts, fmt.Sprintf("histogram-max-%d.bin", order))
		}
		if err = gridMark(dir, manifest, artifacts); err != nil {
			return err
		}
		if err = gridMerge(root); err != nil {
			return err
		}
		log.Printf("GRID completed %s window %d: %d rows saved", o.gridProfile, width, len(orders)*len(percentiles))
	}
	log.Printf("GRID DONE %s: %s", o.gridProfile, filepath.Join(root, "results.csv"))
	return nil
}
