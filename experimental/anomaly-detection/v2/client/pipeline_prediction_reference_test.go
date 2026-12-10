package main

import (
	"bufio"
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"

	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	predictionpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/proto"
	trainingpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/training_service/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
)

// Exercise the per-action adapter over actual gRPC, not just ScoreWindows.
// The small SQL fixtures fit within the service's normal message-size limits.
func verifyPipelinePredictionRPC(t *testing.T, ctx context.Context, trainingAddr, predictionAddr, out string, scores *predictionpb.WindowScoreReport, config *modelpb.NGramHistogramTrainingConfig) {
	t.Helper()
	conn, err := grpc.NewClient(predictionAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := predictionpb.NewPredictionServiceClient(conn)
	modelPath := filepath.Join(out, "calibrated_histogram.bin")
	logPath := filepath.Join(out, "validation", "logs.binproto")
	entries, _ := pipelineRecords(t, logPath)
	batch := &predictionpb.AuditLogBatch{}
	batch.SetLogEntries(entries)
	req := &predictionpb.PredictRequest{}
	req.SetBatchLogs(batch)
	req.SetModelLocation(modelPath)
	response, err := client.Predict(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	findings := response.GetBatchFindings().GetFindings()
	if len(findings) != len(entries) {
		t.Fatalf("batch returned %d findings for %d entries", len(findings), len(entries))
	}
	width := int(scores.GetWindowLength())
	for i, finding := range findings {
		wantAnomaly, wantConfidence := false, 0.0
		if (i+1)%width == 0 {
			window := scores.GetWindows()[i/width]
			wantAnomaly = window.GetIsAnomalous()
			distance := math.Abs(window.GetScore() - scores.GetThreshold())
			wantConfidence = distance / (1 + distance)
		}
		if finding.GetIsAnomalousPredict() != wantAnomaly || math.Abs(finding.GetConfidenceScore()-wantConfidence) > 1e-12 {
			t.Fatalf("per-action finding %d disagrees with window score", i)
		}
		if finding.GetNormalizedQueryTemplate() != entries[i].GetNormalizedQueryTemplate() {
			t.Fatalf("finding %d lost original SQL", i)
		}
	}
	repeated, err := client.Predict(ctx, req)
	if err != nil || !proto.Equal(response, repeated) {
		t.Fatalf("batch state leaked across requests: %v", err)
	}
	fileReq := &predictionpb.PredictRequest{}
	fileReq.SetModelLocation(modelPath)
	fileReq.SetPredictLogPath(logPath)
	fileResponse, err := client.Predict(ctx, fileReq)
	if err != nil {
		t.Fatal(err)
	}
	findingsPath := fileResponse.GetFindingsPath()
	t.Cleanup(func() { os.Remove(findingsPath) })
	f, err := os.Open(findingsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	i := 0
	for scanner.Scan() {
		finding := &modelpb.AnomalyFinding{}
		if err := prototext.Unmarshal(scanner.Bytes(), finding); err != nil {
			t.Fatal(err)
		}
		if i >= len(findings) || !proto.Equal(finding, findings[i]) {
			t.Fatalf("file and batch findings differ at entry %d", i)
		}
		i++
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if i != len(findings) {
		t.Fatal("file findings missing entries")
	}
	singleReq := &predictionpb.PredictRequest{}
	singleReq.SetModelLocation(modelPath)
	singleReq.SetSingleLog(entries[0])
	single, err := client.Predict(ctx, singleReq)
	if err != nil || single.GetSingleFinding().GetIsAnomalousPredict() || single.GetSingleFinding().GetConfidenceScore() != 0 {
		t.Fatalf("single entry unexpectedly completed a window: %v", err)
	}

	// Invalid SQL must fail actual file-scoring and training RPCs explicitly.
	invalidPath := filepath.Join(out, "invalid-sql.binproto")
	invalid, err := os.Create(invalidPath)
	if err != nil {
		t.Fatal(err)
	}
	entry := proto.Clone(entries[0]).(*modelpb.AuditLogEntry)
	entry.SetNormalizedQueryTemplate("DELETE FROM")
	if _, err := protodelim.MarshalTo(invalid, entry); err != nil {
		t.Fatal(err)
	}
	if err := invalid.Close(); err != nil {
		t.Fatal(err)
	}
	scoreReq := &predictionpb.ScoreWindowsRequest{}
	scoreReq.SetModelLocation(modelPath)
	scoreReq.SetValidationLogPath(invalidPath)
	if _, err := client.ScoreWindows(ctx, scoreReq); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid SQL scoring returned %v", err)
	}
	trainConn, err := grpc.NewClient(trainingAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer trainConn.Close()
	trainClient := trainingpb.NewTrainingServiceClient(trainConn)
	trainingConfig := &trainingpb.ModelTrainingConfig{}
	trainingConfig.SetNgramHistogramConfig(config)
	trainReq := &trainingpb.TrainModelsRequest{}
	trainReq.SetTrainLogPath(invalidPath)
	trainReq.SetTrainingConfigs([]*trainingpb.ModelTrainingConfig{trainingConfig})
	if _, err := trainClient.TrainModels(ctx, trainReq); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid SQL training returned %v", err)
	}
	t.Log("Actual single, batch and file Predict RPCs agree with window decisions; repeat requests reset state; training/scoring reject malformed SQL")
}
