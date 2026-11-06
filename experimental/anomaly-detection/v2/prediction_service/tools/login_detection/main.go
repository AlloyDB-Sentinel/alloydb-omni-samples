// Command login_detection scores a split of ConnectionEvent records (validation.binproto or
// test.binproto) against a login profile and writes one LoginFinding per event.
//
// Usage:
//
//	go run ./v2/prediction_service/tools/login_detection \
//	  --profile=output/connections/login_profile.binpb \
//	  --config=v1/client/login_detection_config.textproto \
//	  --warmup_input=output/connections/train.binproto \
//	  --input=output/connections/validation.binproto \
//	  --csv_output=output/connections/validation_flagged.csv
package main

import (
	"bufio"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	findingpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/service"
)

var (
	profilePath     = flag.String("profile", "", "Path to the login profile Model (login_profile.binpb). Required.")
	configPath      = flag.String("config", "", "Path to a LoginDetectionConfig textproto. Required.")
	inputPath       = flag.String("input", "", "Path to the connection events to score, e.g. validation.binproto. Required.")
	warmupInputPath = flag.String("warmup_input", "", "Optional events that come right before --input (usually train.binproto). They fill the sliding windows and are not scored.")
	outputPath      = flag.String("output", "", "Path to write the findings. Defaults to <input name>_findings.binproto next to the input.")
	csvOutputPath   = flag.String("csv_output", "", "Optional path to also write the flagged events as CSV, for reading by hand.")
)

func main() {
	flag.Parse()
	if *profilePath == "" || *configPath == "" || *inputPath == "" {
		log.Fatalf("required flags --profile, --config and --input must be set")
	}
	findingsPath := *outputPath
	if findingsPath == "" {
		inputName := strings.TrimSuffix(filepath.Base(*inputPath), filepath.Ext(*inputPath))
		findingsPath = filepath.Join(filepath.Dir(*inputPath), inputName+"_findings.binproto")
	}

	model, err := loadProfile(*profilePath)
	if err != nil {
		log.Fatalf("Failed to load profile: %v", err)
	}
	detectionConfig, err := loadDetectionConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load detection config: %v", err)
	}
	detector, err := service.NewLoginDetector(model, detectionConfig)
	if err != nil {
		log.Fatalf("Invalid detection setup: %v", err)
	}

	if *warmupInputPath != "" {
		warmupCount, err := readConnectionEventsFile(*warmupInputPath, detector.WarmUp)
		if err != nil {
			log.Fatalf("Failed to warm up from %q: %v", *warmupInputPath, err)
		}
		log.Printf("Warmed up sliding windows with %d events from %q", warmupCount, *warmupInputPath)
	}

	findingsFile, err := os.Create(findingsPath)
	if err != nil {
		log.Fatalf("Failed to create findings file: %v", err)
	}
	findingsWriter := bufio.NewWriter(findingsFile)
	var flaggedFindings []*findingpb.LoginFinding
	var flaggedCount int
	eventCount, err := readConnectionEventsFile(*inputPath, func(event *genpb.ConnectionEvent) error {
		finding, err := detector.Judge(event)
		if err != nil {
			return err
		}
		if _, err := protodelim.MarshalTo(findingsWriter, finding); err != nil {
			return err
		}
		if finding.GetIsFlagged() {
			flaggedCount++
			if *csvOutputPath != "" {
				flaggedFindings = append(flaggedFindings, finding)
			}
		}
		return nil
	})
	if err != nil {
		log.Fatalf("Failed to score %q: %v", *inputPath, err)
	}
	if err := findingsWriter.Flush(); err != nil {
		log.Fatalf("Failed to write findings: %v", err)
	}
	if err := findingsFile.Close(); err != nil {
		log.Fatalf("Failed to write findings: %v", err)
	}
	if *csvOutputPath != "" {
		if err := writeFlaggedFindingsCsv(*csvOutputPath, flaggedFindings); err != nil {
			log.Fatalf("Failed to write CSV: %v", err)
		}
	}
	log.Printf("Scored %d events from %q, flagged %d, findings in %q", eventCount, *inputPath, flaggedCount, findingsPath)
}

func loadProfile(path string) (*modelpb.Model, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	model := &modelpb.Model{}
	if err := proto.Unmarshal(data, model); err != nil {
		return nil, fmt.Errorf("failed to parse %q: %w", path, err)
	}
	return model, nil
}

func loadDetectionConfig(path string) (*modelpb.LoginDetectionConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	detectionConfig := &modelpb.LoginDetectionConfig{}
	if err := prototext.Unmarshal(data, detectionConfig); err != nil {
		return nil, fmt.Errorf("failed to parse %q: %w", path, err)
	}
	return detectionConfig, nil
}

func readConnectionEventsFile(path string, handleEvent func(*genpb.ConnectionEvent) error) (int, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	return readConnectionEvents(bufio.NewReader(file), handleEvent)
}

// readConnectionEvents passes every length-delimited ConnectionEvent to handleEvent in file order and
// returns how many were read.
func readConnectionEvents(reader *bufio.Reader, handleEvent func(*genpb.ConnectionEvent) error) (int, error) {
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
		if err := handleEvent(event); err != nil {
			return eventCount, fmt.Errorf("connection event %d: %w", eventCount, err)
		}
		eventCount++
	}
}

// writeFlaggedFindingsCsv writes one row per flagged event with its score, the checks that fired and
// the ground truth label, so the output can be read in a spreadsheet.
func writeFlaggedFindingsCsv(path string, findings []*findingpb.LoginFinding) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	csvWriter := csv.NewWriter(file)
	if err := csvWriter.Write([]string{"time_utc", "client_address", "db_user", "outcome", "score", "fired_checks", "reasons", "ground_truth_profile"}); err != nil {
		file.Close()
		return err
	}
	for _, finding := range findings {
		event := finding.GetEvent()
		var checkNames, reasons []string
		for _, firedCheck := range finding.GetFiredChecks() {
			checkNames = append(checkNames, strings.TrimPrefix(firedCheck.GetCheck().String(), "LOGIN_CHECK_"))
			reasons = append(reasons, firedCheck.GetReason())
		}
		row := []string{
			time.UnixMilli(event.GetTimestampMs()).UTC().Format("2006-01-02 15:04:05.000"),
			event.GetClientAddress(),
			event.GetDbUser(),
			strings.TrimPrefix(event.GetOutcome().String(), "CONNECTION_OUTCOME_"),
			strconv.FormatFloat(finding.GetScore(), 'g', -1, 64),
			strings.Join(checkNames, " + "),
			strings.Join(reasons, "; "),
			strings.TrimPrefix(event.GetGroundTruthProfile().String(), "ATTACKER_PROFILE_"),
		}
		if err := csvWriter.Write(row); err != nil {
			file.Close()
			return err
		}
	}
	csvWriter.Flush()
	if err := csvWriter.Error(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
