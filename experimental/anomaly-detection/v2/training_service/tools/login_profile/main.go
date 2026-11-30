// Command login_profile builds the database-wide login profile from a training split of
// ConnectionEvent records (train.binproto) and writes it as a Model.
//
// Usage:
//
//	go run ./v2/training_service/tools/login_profile \
//	  --input=output/connections/train.binproto \
//	  --config=v1/client/login_profile_training_config.textproto \
//	  --training_start_time_ms=1767571200000 //	  --training_end_time_ms=1773619200000
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/training_service/service"
)

var (
	inputPath           = flag.String("input", "", "Path to the training split of connection events (train.binproto). Required.")
	configPath          = flag.String("config", "", "Path to a LoginProfileTrainingConfig textproto. Optional; nothing is ignored when unset.")
	outputPath          = flag.String("output", "", "Path to write the profile Model (binary). Defaults to login_profile.binpb next to the input.")
	textOutputPath      = flag.String("text_output", "", "Optional path to also write the profile as readable textproto.")
	trainingStartTimeMs = flag.Int64("training_start_time_ms", 0, "Optional start of the training period (in milliseconds). Any event before it is an error.")
	trainingEndTimeMs   = flag.Int64("training_end_time_ms", 0, "Optional end of the training period (in milliseconds). Any event at or after it is an error, so test data can never leak into the profile.")
)

func main() {
	flag.Parse()
	if *inputPath == "" {
		log.Fatalf("required flag --input is not set")
	}
	profilePath := *outputPath
	if profilePath == "" {
		profilePath = filepath.Join(filepath.Dir(*inputPath), "login_profile.binpb")
	}

	trainingConfig, err := loadTrainingConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load training config: %v", err)
	}
	trainer, err := service.NewLoginProfileTrainer(trainingConfig)
	if err != nil {
		log.Fatalf("Invalid training config: %v", err)
	}
	// With both ends set, hourly stats cover the whole period, including quiet first and last hours.
	if *trainingStartTimeMs > 0 && *trainingEndTimeMs > 0 {
		if err := trainer.SetTrainingPeriod(*trainingStartTimeMs, *trainingEndTimeMs); err != nil {
			log.Fatalf("Invalid training period: %v", err)
		}
	}

	inputFile, err := os.Open(*inputPath)
	if err != nil {
		log.Fatalf("Failed to open input file: %v", err)
	}
	defer inputFile.Close()
	eventCount, err := countTrainingEvents(bufio.NewReader(inputFile), trainer, *trainingStartTimeMs, *trainingEndTimeMs)
	if err != nil {
		log.Fatalf("Failed to read %q: %v", *inputPath, err)
	}

	model := trainer.BuildModel()
	if err := writeProfile(model, profilePath, *textOutputPath); err != nil {
		log.Fatalf("Failed to write profile: %v", err)
	}
	profile := model.GetLoginProfile().GetModelData()
	log.Printf("Read %d training events (%d after ignore rules) into %q", eventCount, model.GetMetadata().GetTotalLogEntriesProcessed(), profilePath)
	log.Printf("Profile - Seen addresses: %d, Seen users: %d, Training hours: %d, Successful logins/hour mean: %.2f",
		len(profile.GetSeenClientAddresses()), len(profile.GetSeenDbUsers()), profile.GetTrainingHours(), profile.GetSuccessfulLoginsPerHour().GetMean())
}

// loadTrainingConfig reads a LoginProfileTrainingConfig textproto. An empty path returns an empty config.
func loadTrainingConfig(path string) (*modelpb.LoginProfileTrainingConfig, error) {
	trainingConfig := &modelpb.LoginProfileTrainingConfig{}
	if path == "" {
		return trainingConfig, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := prototext.Unmarshal(data, trainingConfig); err != nil {
		return nil, fmt.Errorf("failed to parse %q: %w", path, err)
	}
	return trainingConfig, nil
}

// countTrainingEvents feeds every length-delimited ConnectionEvent into the trainer and returns how many
// were read. When positive, trainingStartMs and trainingEndMs reject events before the start or at or
// after the end.
func countTrainingEvents(reader *bufio.Reader, trainer *service.LoginProfileTrainer, trainingStartMs, trainingEndMs int64) (int, error) {
	eventCount := 0
	for {
		event := &genpb.ConnectionEvent{}
		err := protodelim.UnmarshalFrom(reader, event)
		if errors.Is(err, io.EOF) {
			return eventCount, nil
		}
		if err != nil {
			return eventCount, fmt.Errorf("failed to read connection event %d: %w", eventCount, err)
		}
		if trainingStartMs > 0 && event.GetTimestampMs() < trainingStartMs {
			return eventCount, fmt.Errorf("connection event %d at %d is before the training start %d", eventCount, event.GetTimestampMs(), trainingStartMs)
		}
		if trainingEndMs > 0 && event.GetTimestampMs() >= trainingEndMs {
			return eventCount, fmt.Errorf("connection event %d at %d is at or after the training end %d; pass only the training split", eventCount, event.GetTimestampMs(), trainingEndMs)
		}
		if err := trainer.Count(event); err != nil {
			return eventCount, fmt.Errorf("connection event %d: %w", eventCount, err)
		}
		eventCount++
	}
}

// writeProfile writes the model in binary, and as textproto when textPath is set.
func writeProfile(model *modelpb.Model, binaryPath, textPath string) error {
	binaryData, err := proto.Marshal(model)
	if err != nil {
		return err
	}
	if err := os.WriteFile(binaryPath, binaryData, 0644); err != nil {
		return err
	}
	if textPath == "" {
		return nil
	}
	textData, err := prototext.MarshalOptions{Multiline: true}.Marshal(model)
	if err != nil {
		return err
	}
	return os.WriteFile(textPath, textData, 0644)
}
