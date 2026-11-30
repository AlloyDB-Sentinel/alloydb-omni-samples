// Command scenario1_login tunes the suspicious login checks. For each seed it generates 14 weeks of
// connection events in a temporary folder, builds the login profile from the 10 training weeks, scores the
// 2 validation weeks once per settings combination and grades each run. Generated data is deleted after
// each seed, so only the results are kept. The test weeks are never scored here.
//
// Usage, from experimental/anomaly-detection:
//
//	go run ./v2/experiments/scenario1_login \
//	  --seed_count=2 \
//	  --sweep=odd_hour.weight=1,2,3 \
//	  --sweep=alert_line=2,3,4 \
//	  --output=output/experiments/small_test
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/evaluator"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/service"
	trainingservice "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/training_service/service"
)

const week = 7 * 24 * time.Hour

var (
	// 14 weeks from Monday 2026-01-05 00:00 UTC: 10 training, 2 validation, 2 test.
	simulationStart = time.Date(2026, time.January, 5, 0, 0, 0, 0, time.UTC)
	trainingEnd     = simulationStart.Add(10 * week)
	validationEnd   = trainingEnd.Add(2 * week)
	simulationEnd   = validationEnd.Add(2 * week)
)

// sweepFlags collects every --sweep flag.
type sweepFlags []string

func (s *sweepFlags) String() string         { return strings.Join(*s, " ") }
func (s *sweepFlags) Set(value string) error { *s = append(*s, value); return nil }

var (
	generatorConfigPath  = flag.String("generator_config", "v1/client/connection_generator_config.textproto", "Generator settings (ConnectionSamplingConfig textproto).")
	profileConfigPath    = flag.String("profile_config", "v1/client/login_profile_training_config.textproto", "Login profile settings (LoginProfileTrainingConfig textproto).")
	detectionConfigPath  = flag.String("detection_config", "v1/client/login_detection_config.textproto", "Default detection settings (LoginDetectionConfig textproto). Each sweep changes one setting from these.")
	firstSeed            = flag.Int64("first_seed", 42, "First generator seed. Seeds first_seed to first_seed+seed_count-1 are run.")
	seedCount            = flag.Int("seed_count", 10, "Number of seeds.")
	outputDir            = flag.String("output", "v2/experiments/scenario1_login/results", "Folder for the report and CSVs.")
	objectiveBeta        = flag.Float64("objective_beta", 1, "Settings are ranked by F-beta on validation. 1 is F1; 2 counts recall twice as much as precision.")
	rankBy               = flag.String("rank_by", rankByTypeAverage, "How the best value of each sweep is picked: type_average (each attacker type's recall counts equally) or f_beta.")
	maxFalseAlarmsPerDay = flag.Float64("max_false_alarms_per_day", 0, "When positive, values with more false alarms per day than this cannot be picked as best.")
	incidentGap          = flag.Duration("incident_gap", 30*time.Minute, "An attacker's logins belong to one incident while each comes within this long of the previous one.")
	keepData             = flag.Bool("keep_data", false, "Keep each seed's generated data in the temporary folder instead of deleting it.")
	sweeps               sweepFlags
)

func main() {
	flag.Var(&sweeps, "sweep", "A setting to try several values of, e.g. odd_hour.weight=1,2,3. Repeatable.")
	flag.Parse()
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	if _, err := os.Stat("go.mod"); err != nil {
		return fmt.Errorf("run from experimental/anomaly-detection (go.mod not found): %w", err)
	}
	if *seedCount < 1 {
		return fmt.Errorf("--seed_count must be at least 1")
	}
	if *rankBy != rankByTypeAverage && *rankBy != rankByFBeta {
		return fmt.Errorf("--rank_by must be %s or %s, got %q", rankByTypeAverage, rankByFBeta, *rankBy)
	}
	if !(*objectiveBeta > 0) {
		return fmt.Errorf("--objective_beta must be positive")
	}
	var parsedSweeps []settingSweep
	for _, sweepFlag := range sweeps {
		parsedSweep, err := parseSettingSweep(sweepFlag)
		if err != nil {
			return err
		}
		parsedSweeps = append(parsedSweeps, parsedSweep)
	}
	profileConfig := &modelpb.LoginProfileTrainingConfig{}
	if err := loadTextproto(*profileConfigPath, profileConfig); err != nil {
		return err
	}
	defaultDetectionConfig := &modelpb.LoginDetectionConfig{}
	if err := loadTextproto(*detectionConfigPath, defaultDetectionConfig); err != nil {
		return err
	}
	combinations, err := buildSettingsCombinations(defaultDetectionConfig, parsedSweeps)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outputDir, 0755); err != nil {
		return err
	}

	temporaryDir, err := os.MkdirTemp("", "scenario1-login-")
	if err != nil {
		return err
	}
	if !*keepData {
		defer os.RemoveAll(temporaryDir)
	}
	generatorPath := filepath.Join(temporaryDir, "generator.exe")
	if output, err := exec.Command("go", "build", "-o", generatorPath, "./v1/generator/src").CombinedOutput(); err != nil {
		return fmt.Errorf("build generator: %w\n%s", err, output)
	}

	log.Printf("Running %d settings combinations on %d seeds", len(combinations), *seedCount)
	var seedRuns []seedRun
	for seed := *firstSeed; seed < *firstSeed+int64(*seedCount); seed++ {
		seedStart := time.Now()
		seedDir := filepath.Join(temporaryDir, fmt.Sprintf("seed_%d", seed))
		if err := generateSeed(generatorPath, seedDir, seed); err != nil {
			return err
		}
		seedData, err := loadSeedData(seedDir, profileConfig)
		if err != nil {
			return fmt.Errorf("seed %d: %w", seed, err)
		}
		if !*keepData {
			if err := os.RemoveAll(seedDir); err != nil {
				return err
			}
		}
		prepared := time.Since(seedStart)
		for _, combination := range combinations {
			report, err := scoreCombination(seedData, combination.config, *incidentGap)
			if err != nil {
				return fmt.Errorf("seed %d, %s: %w", seed, combination.label(), err)
			}
			seedRuns = append(seedRuns, seedRun{seed: seed, combination: combination, report: report})
		}
		log.Printf("Seed %d: %d validation events, data and profile in %v, %d combinations in %v",
			seed, len(seedData.validationEvents), prepared.Round(time.Second), len(combinations), (time.Since(seedStart) - prepared).Round(time.Second))
	}

	summaries := summarizeCombinations(combinations, seedRuns, *objectiveBeta, *rankBy)
	if err := writeResults(*outputDir, seedRuns, summaries, parsedSweeps, *objectiveBeta, *seedCount); err != nil {
		return err
	}
	log.Printf("Wrote results to %s", *outputDir)
	return nil
}

func loadTextproto(path string, message proto.Message) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := prototext.Unmarshal(data, message); err != nil {
		return fmt.Errorf("failed to parse %q: %w", path, err)
	}
	return nil
}

func generateSeed(generatorPath, seedDir string, seed int64) error {
	command := exec.Command(generatorPath,
		"--config_file="+*generatorConfigPath,
		"--output_dir="+seedDir,
		fmt.Sprintf("--seed=%d", seed),
		fmt.Sprintf("--start_time_ms=%d", simulationStart.UnixMilli()),
		fmt.Sprintf("--train_end_time_ms=%d", trainingEnd.UnixMilli()),
		fmt.Sprintf("--validation_end_time_ms=%d", validationEnd.UnixMilli()),
		fmt.Sprintf("--end_time_ms=%d", simulationEnd.UnixMilli()))
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("generate seed %d: %w\n%s", seed, err, output)
	}
	return nil
}

// seedData is what scoring needs from one seed, held in memory so the generated files can be deleted.
type seedData struct {
	profile *modelpb.Model
	// The end of training, as long as the longest window, to fill the sliding windows before validation.
	warmUpEvents     []*genpb.ConnectionEvent
	validationEvents []*genpb.ConnectionEvent
}

// loadSeedData builds the profile from train.binproto and reads validation.binproto into memory.
func loadSeedData(seedDir string, profileConfig *modelpb.LoginProfileTrainingConfig) (*seedData, error) {
	trainer, err := trainingservice.NewLoginProfileTrainer(profileConfig)
	if err != nil {
		return nil, err
	}
	if err := trainer.SetTrainingPeriod(simulationStart.UnixMilli(), trainingEnd.UnixMilli()); err != nil {
		return nil, err
	}
	var longestWindow time.Duration
	for _, windowConfig := range profileConfig.GetWindows() {
		longestWindow = max(longestWindow, windowConfig.GetWindow().AsDuration())
	}
	warmUpStartMs := trainingEnd.Add(-longestWindow).UnixMilli()

	loaded := &seedData{}
	err = readConnectionEventsFile(filepath.Join(seedDir, "train.binproto"), func(event *genpb.ConnectionEvent) error {
		if event.GetTimestampMs() >= warmUpStartMs {
			loaded.warmUpEvents = append(loaded.warmUpEvents, event)
		}
		return trainer.Count(event)
	})
	if err != nil {
		return nil, fmt.Errorf("train.binproto: %w", err)
	}
	loaded.profile = trainer.BuildModel()
	err = readConnectionEventsFile(filepath.Join(seedDir, "validation.binproto"), func(event *genpb.ConnectionEvent) error {
		loaded.validationEvents = append(loaded.validationEvents, event)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("validation.binproto: %w", err)
	}
	return loaded, nil
}

func readConnectionEventsFile(path string, handleEvent func(*genpb.ConnectionEvent) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 1<<20)
	for eventCount := 0; ; eventCount++ {
		event := &genpb.ConnectionEvent{}
		err := protodelim.UnmarshalFrom(reader, event)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("failed to read connection event %d: %w", eventCount, err)
		}
		if err := handleEvent(event); err != nil {
			return fmt.Errorf("connection event %d: %w", eventCount, err)
		}
	}
}

// scoreCombination runs detection with one settings combination over a seed's validation weeks and grades it.
func scoreCombination(data *seedData, detectionConfig *modelpb.LoginDetectionConfig, incidentGap time.Duration) (evaluator.LoginGradeReport, error) {
	detector, err := service.NewLoginDetector(data.profile, detectionConfig)
	if err != nil {
		return evaluator.LoginGradeReport{}, err
	}
	for _, event := range data.warmUpEvents {
		if err := detector.WarmUp(event); err != nil {
			return evaluator.LoginGradeReport{}, err
		}
	}
	grader, err := evaluator.NewLoginGrader(incidentGap)
	if err != nil {
		return evaluator.LoginGradeReport{}, err
	}
	for _, event := range data.validationEvents {
		finding, err := detector.Judge(event)
		if err != nil {
			return evaluator.LoginGradeReport{}, err
		}
		if err := grader.Add(finding); err != nil {
			return evaluator.LoginGradeReport{}, err
		}
	}
	return grader.Report(), nil
}
