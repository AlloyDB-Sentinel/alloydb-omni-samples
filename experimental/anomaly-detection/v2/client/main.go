// Command client orchestrates reproducible Markov generation and baseline training.
package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	"log"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	clientpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/client/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	trainingpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/training_service/proto"
)

type options struct {
	sweepValidationActions                                                 int64
	sweepValidationSeed                                                    int64
	sweepMaxN                                                              int
	sweepBaselineMaxN                                                      int
	sweepBaselineWindow                                                    *int
	sweepBaselinePercentile                                                *float64
	sweepAnomalyProportion                                                 *float64
	sweepWorkers                                                           int
	gridProfile, gridWindows, gridOrders, gridPercentiles, gridFingerprint string
	gridSeedGroup, gridTrainingWindows, gridCalibrationWindows             int
	gridValidationActions                                                  int64
	gridAnomalyProportion                                                  float64
	gridAnomalyAlphabet, gridAnomalyPreferred                              string
	gridAnomalyPreferredProbability                                        float64
	gridMatchTrainingUnigrams                                              bool
	experimentPath, generatorBin, outputDir, serverAddr                    string
	predictionAddr, modelPath, validationLogPath                           string
	sweepWindowMin, sweepWindowMax                                         int
}

func main() {
	var o options
	grid := flag.Bool("parameter_grid", false, "Run a resumable local parameter grid using shared input streams; no services required.")
	flag.StringVar(&o.gridProfile, "grid_profile", "standard_user", "Profile name in grid exports.")
	flag.StringVar(&o.gridWindows, "grid_windows", "100,500,800,1000,1500,2500", "Grid window sizes.")
	flag.StringVar(&o.gridOrders, "grid_orders", "3,7", "Grid maximum n-gram orders.")
	flag.StringVar(&o.gridPercentiles, "grid_percentiles", "0.95,0.97,0.99,0.999", "Grid calibration percentiles.")
	flag.StringVar(&o.gridFingerprint, "grid_fingerprint", "", "Runner/binary fingerprint for safe resume.")
	flag.IntVar(&o.gridSeedGroup, "grid_seed_group", 0, "Seed group; uses 42/43/44 plus 1000 per group.")
	flag.IntVar(&o.gridTrainingWindows, "grid_training_windows", 1000, "Minimum complete training windows at the largest window size.")
	flag.IntVar(&o.gridCalibrationWindows, "grid_calibration_windows", 10000, "Complete calibration windows per grid setting.")
	flag.Int64Var(&o.gridValidationActions, "grid_validation_actions", 1000000, "Shared validation action count.")
	flag.Float64Var(&o.gridAnomalyProportion, "grid_anomaly_proportion", .001, "Fraction of anomalous validation actions.")
	flag.StringVar(&o.gridAnomalyAlphabet, "grid_anomaly_alphabet_config", "", "Optional explicit anomaly alphabet config; leaves normal profile unchanged.")
	flag.StringVar(&o.gridAnomalyPreferred, "grid_anomaly_preferred_template", "", "Optional preferred template in the explicit anomaly alphabet.")
	flag.Float64Var(&o.gridAnomalyPreferredProbability, "grid_anomaly_preferred_probability", .6, "Probability reserved for the preferred anomaly template.")
	flag.BoolVar(&o.gridMatchTrainingUnigrams, "grid_match_training_unigrams", false, "Match normal training action proportions and shuffle anomalous actions without transition rules.")
	flag.StringVar(&o.experimentPath, "experiment_config", "v2/client/configs/standard_user.textproto", "Experiment configuration (.textproto).")
	flag.StringVar(&o.generatorBin, "generator_bin", "./bin/generator", "Generator executable.")
	flag.StringVar(&o.outputDir, "output_dir", "output/experiment", "Directory for training logs, experiment configuration and model exports.")
	flag.StringVar(&o.serverAddr, "server_addr", "localhost:50051", "Training service address.")
	flag.StringVar(&o.predictionAddr, "prediction_server_addr", "localhost:50052", "Prediction service for calibration and validation scoring.")
	flag.StringVar(&o.modelPath, "model_path", "", "Validation-only mode: existing calibrated model; requires --validation_log_path.")
	flag.StringVar(&o.validationLogPath, "validation_log_path", "", "Existing validation logs. Otherwise a separate normal validation stream is generated.")
	flag.IntVar(&o.sweepWorkers, "sweep_workers", 1, "Concurrent sweep trials (1–8); does not change experiment conditions.")
	sweep := flag.String("sweep", "", "Comma-separated parameters to sweep, or all; writes CSV and plots.")
	points := flag.Int("sweep_points", 20, "Settings per parameter (regular sweeps >=20; offline tolerance >=2).")
	flag.IntVar(&o.sweepWindowMin, "sweep_window_min", 0, "Optional minimum window length; set with sweep_window_max for a linear grid.")
	flag.IntVar(&o.sweepWindowMax, "sweep_window_max", 0, "Optional maximum window length for a linear grid.")
	repeats := flag.Int("sweep_repeats", 3, "Independent seed triplets per setting.")
	fprLimit := flag.Float64("sweep_fpr_limit", 0.05, "Maximum mean false-positive rate for recall-first ranking.")
	timeout := flag.Duration("timeout", 30*time.Minute, "Timeout per experiment, including each sweep trial.")
	toleranceFrom := flag.String("tolerance_from", "", "Offline percentile sweep using a completed trial directory; no services needed.")
	toleranceMin := flag.Float64("tolerance_min", 0, "Minimum empirical calibration percentile, inclusive.")
	toleranceMax := flag.Float64("tolerance_max", 1, "Maximum empirical calibration percentile, inclusive.")
	flag.Int64Var(&o.sweepValidationActions, "sweep_validation_actions", 0, "Override generated validation size (0 keeps the 200,000 sweep default).")
	flag.Int64Var(&o.sweepValidationSeed, "sweep_validation_seed", 0, "Override validation seed (0 keeps the experiment configuration).")
	flag.IntVar(&o.sweepMaxN, "sweep_max_n", 3, "Largest max_n tested in the order sweep (1–10).")
	flag.IntVar(&o.sweepBaselineMaxN, "sweep_baseline_max_n", 3, "Fixed max_n for sweeps of other parameters (1–10).")
	o.sweepBaselineWindow = flag.Int("sweep_baseline_window", 300, "Fixed window length when sweeping another parameter.")
	o.sweepBaselinePercentile = flag.Float64("sweep_baseline_percentile", .99, "Fixed calibration percentile when sweeping another parameter (strictly between 0 and 1).")
	flag.Func("sweep_anomaly_proportion", "Override the fraction of anomalous validation actions in [0,1] (default from config, normally 0.01).", func(value string) error {
		p, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return err
		}
		o.sweepAnomalyProportion = &p
		return nil
	})
	flag.Parse()
	if *grid {
		if *sweep != "" || *toleranceFrom != "" || o.modelPath != "" || o.validationLogPath != "" {
			log.Fatal("parameter_grid cannot be combined with other run modes")
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		if err := runParameterGrid(ctx, o); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *toleranceFrom != "" {
		if *sweep != "" {
			log.Fatal("tolerance_from and sweep are mutually exclusive")
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		if err := runToleranceSweep(ctx, *toleranceFrom, o.outputDir, *points, *toleranceMin, *toleranceMax, *fprLimit); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *sweep != "" {
		if err := runSweep(o, *sweep, *points, *repeats, *fprLimit, *timeout); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if err := run(ctx, o); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, o options) error {
	if o.modelPath != "" {
		if o.validationLogPath == "" {
			return fmt.Errorf("--model_path requires --validation_log_path for validation-only mode")
		}
		out, err := filepath.Abs(o.outputDir)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(out, 0755); err != nil {
			return err
		}
		return validateWindows(ctx, o, out, o.modelPath, o.validationLogPath)
	}
	experiment, err := readExperiment(o.experimentPath)
	if err != nil {
		return err
	}
	configData, err := os.ReadFile(experiment.GetGeneratorConfigPath())
	if err != nil {
		return err
	}
	config := &genpb.QueryTemplateConfigs{}
	if err := prototext.Unmarshal(configData, config); err != nil {
		return err
	}
	if config.GetMarkovSampling() == nil {
		return fmt.Errorf("this pipeline requires a markov_sampling configuration")
	}
	if len(config.GetMarkovSampling().GetInjections()) > 0 || config.GetMarkovSampling().HasAutoInjection() {
		return fmt.Errorf("training/calibration generator config must not contain injections; put them in the experiment's validation specification")
	}
	for _, node := range config.GetMarkovSampling().GetNodes() {
		if node.GetTemplate().GetIsGroundTruthAnomalous() {
			return fmt.Errorf("training/calibration templates must be normal")
		}
	}
	out, err := filepath.Abs(o.outputDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "experiment.textproto"), []byte(prototext.Format(experiment)), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "generator_config.textproto"), configData, 0644); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, o.generatorBin,
		"--config_file="+filepath.Join(out, "generator_config.textproto"), "--output_dir="+out,
		fmt.Sprintf("--num_logs=%d", experiment.GetTrainingActions()), fmt.Sprintf("--start_time_ms=%d", experiment.GetStartTimeMs()),
		fmt.Sprintf("--seed=%d", experiment.GetTrainingSeed()))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("generator: %w", err)
	}
	if err := exportLogs(ctx, out, experiment.GetTrainingActions()); err != nil {
		return err
	}
	log.Printf("Generated %d actions; training on every record", experiment.GetTrainingActions())

	conn, err := grpc.NewClient(o.serverAddr, grpc.WithTransportCredentials(local.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	trainingConfig := &trainingpb.ModelTrainingConfig{}
	trainingConfig.SetNgramHistogramConfig(experiment.GetTrainingConfig())
	req := &trainingpb.TrainModelsRequest{}
	req.SetTrainLogPath(filepath.Join(out, "logs.binproto"))
	req.SetTrainingConfigs([]*trainingpb.ModelTrainingConfig{trainingConfig})
	if err := os.WriteFile(filepath.Join(out, "training_request.textproto"), []byte(prototext.Format(req)), 0644); err != nil {
		return err
	}
	resp, err := trainingpb.NewTrainingServiceClient(conn).TrainModels(ctx, req)
	if err != nil {
		return fmt.Errorf("training RPC: %w", err)
	}
	if err := writeJSON(filepath.Join(out, "training_response.json"), resp); err != nil {
		return err
	}
	if len(resp.GetResults()) != 1 {
		return fmt.Errorf("expected one trained model, got %d", len(resp.GetResults()))
	}
	// Like train_log_path, model_location uses a filesystem shared with the service.
	modelBytes, err := os.ReadFile(resp.GetResults()[0].GetModelLocation())
	if err != nil {
		return err
	}
	model := &modelpb.Model{}
	if err := proto.Unmarshal(modelBytes, model); err != nil {
		return err
	}
	if !model.HasNgramHistogram() || model.GetMetadata().GetTotalLogEntriesProcessed() != experiment.GetTrainingActions() {
		return fmt.Errorf("training returned an unexpected model or action count")
	}
	if !proto.Equal(model.GetNgramHistogram().GetConfig(), experiment.GetTrainingConfig()) {
		return fmt.Errorf("trained model configuration differs from requested n-gram order or window length")
	}
	histograms := model.GetNgramHistogram().GetModelData().GetHistograms()
	if len(histograms) != int(experiment.GetTrainingConfig().GetMaxN()) {
		return fmt.Errorf("trained model does not contain every requested n-gram order")
	}
	for i, histogram := range histograms {
		if histogram.GetN() != int32(i+1) {
			return fmt.Errorf("trained model has missing or out-of-order n-gram distributions")
		}
	}
	if err := os.WriteFile(filepath.Join(out, "histogram.bin"), modelBytes, 0644); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(out, "histogram.json"), model); err != nil {
		return err
	}
	for _, d := range model.GetNgramHistogram().GetModelData().GetHistograms() {
		log.Printf("n=%d: %d n-gram occurrences, %d observed sequences", d.GetN(), d.GetTotalWindows(), len(d.GetEntries()))
	}
	data := model.GetNgramHistogram().GetModelData()
	log.Printf("Window statistics: %d complete windows, %d trailing actions", data.GetCompleteWindows(), data.GetTrailingActions())
	return calibrateAndValidate(ctx, o, experiment, out, model)
}

func readExperiment(path string) (*clientpb.MarkovExperimentConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	config := &clientpb.MarkovExperimentConfig{}
	if err := prototext.Unmarshal(data, config); err != nil {
		return nil, fmt.Errorf("experiment config: %w", err)
	}
	training := config.GetTrainingConfig()
	if training == nil {
		return nil, fmt.Errorf("training_config is required")
	}
	if !training.HasWindowLength() {
		training.SetWindowLength(300)
	}
	if config.GetGeneratorConfigPath() == "" || config.GetTrainingActions() <= 0 || config.GetTrainingActions() > int64(^uint(0)>>1) || training.GetMaxN() < 1 || training.GetMaxN() > common.MaxNGramOrder || training.GetWindowLength() < training.GetMaxN() {
		return nil, fmt.Errorf("require a generator config path, positive training_actions, max_n in [1,10], and window_length >= max_n")
	}
	if config.GetTrainingActions() < 2*int64(training.GetWindowLength()) {
		return nil, fmt.Errorf("variance scoring requires at least two complete training windows")
	}
	if config.GetScoringConfig() == nil {
		scoring := &modelpb.NGramScoringConfig{}
		scoring.SetStandardDeviationFloorCount(1)
		config.SetScoringConfig(scoring)
	}
	floor := config.GetScoringConfig().GetStandardDeviationFloorCount()
	if math.IsNaN(floor) || math.IsInf(floor, 0) || floor <= 0 {
		return nil, fmt.Errorf("standard_deviation_floor_count must be finite and positive")
	}
	if !config.HasCalibrationActions() {
		config.SetCalibrationActions(300000)
	}
	if !config.HasCalibrationSeed() {
		config.SetCalibrationSeed(43)
	}
	if !config.HasValidationActions() {
		config.SetValidationActions(30000)
	}
	if !config.HasValidationSeed() {
		config.SetValidationSeed(44)
	}
	if config.GetCalibrationActions() < 2*int64(training.GetWindowLength()) || config.GetCalibrationActions() > int64(^uint(0)>>1) || config.GetValidationActions() < int64(training.GetWindowLength()) || config.GetValidationActions() > int64(^uint(0)>>1) {
		return nil, fmt.Errorf("calibration needs at least two complete windows and validation at least one")
	}
	if config.GetTrainingSeed() == config.GetCalibrationSeed() || config.GetTrainingSeed() == config.GetValidationSeed() || config.GetCalibrationSeed() == config.GetValidationSeed() {
		return nil, fmt.Errorf("training, calibration and validation seeds must differ")
	}
	percentile := config.GetCalibrationPercentile()
	if math.IsNaN(percentile) || percentile <= 0 || percentile >= 1 {
		return nil, fmt.Errorf("calibration_percentile must be in (0,1)")
	}
	if err := validateExperimentInjections(config); err != nil {
		return nil, err
	}
	return config, nil
}

func writeJSON(path string, message proto.Message) error {
	data, err := (protojson.MarshalOptions{Indent: "  ", UseProtoNames: true, EmitUnpopulated: true}).Marshal(message)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0644)
}
