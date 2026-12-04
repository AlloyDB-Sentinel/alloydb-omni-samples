package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	training "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/training_service/service"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	predictionpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/proto"
)

func TestExcessiveDataReadsService(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	config := &modelpb.ExcessiveDataReadsTrainingConfig{}
	config.SetShortWindowStdDevMultiplier(6)
	config.SetLongWindowStdDevMultiplier(4)
	config.SetShortWindowDuration(durationpb.New(2 * time.Minute))
	config.SetLongWindowDuration(durationpb.New(10 * time.Minute))
	config.SetTrainingStartTime(timestamppb.New(start))
	config.SetTrainingEndTime(timestamppb.New(start.Add(7 * 24 * time.Hour)))
	trainer, err := training.NewExcessiveDataReadsTrainer(config)
	if err != nil {
		t.Fatal(err)
	}
	trainer.Count(common.ExtractedLogFeatures{TimestampMs: start.UnixMilli(), RowsReturned: 60})
	trainer.Count(common.ExtractedLogFeatures{TimestampMs: start.Add(5 * time.Minute).UnixMilli(), RowsReturned: 40})
	path := filepath.Join(t.TempDir(), "model.bin")
	createTestModelFile(ctx, t, path, trainer.BuildModel())
	server := NewPredictionServer()
	filter := &predictionpb.ModelFilter{}
	filter.SetExcessiveDataReads(config)
	listReq := &predictionpb.ListModelsRequest{}
	listReq.SetModelLocation(path)
	listReq.SetFilter(filter)
	listed, err := server.ListModels(ctx, listReq)
	if err != nil || len(listed.GetModels()) != 1 || listed.GetModels()[0].GetExcessiveDataReadsConfig() == nil {
		t.Fatalf("ListModels() = %v, %v", listed, err)
	}
	filterConfig := &modelpb.ExcessiveDataReadsTrainingConfig{}
	filterConfig.SetShortWindowDuration(durationpb.New(3 * time.Minute))
	filter.SetExcessiveDataReads(filterConfig)
	listed, err = server.ListModels(ctx, listReq)
	if err != nil || len(listed.GetModels()) != 0 {
		t.Fatalf("ListModels() with a different window = %v, %v", listed, err)
	}

	// Training learns thresholds of 60 and 100 for the 2- and 10-minute windows.
	reads := []struct {
		minute    time.Duration
		rows      int64
		anomalous bool
	}{
		{0, 60, false},
		{5, 40, false},  // The first read has expired from the short window.
		{10, 60, false}, // The first read has also expired from the long window.
		{11, 1, true},   // Only the long window exceeds its threshold.
	}
	var entries []*modelpb.AuditLogEntry
	for _, read := range reads {
		entry := &modelpb.AuditLogEntry{}
		entry.SetTimestampMs(start.Add(read.minute * time.Minute).UnixMilli())
		entry.SetRowsReturned(read.rows)
		entries = append(entries, entry)
	}
	request := makeBatchLogsPredictRequest(entries, path)
	for i := 0; i < 2; i++ {
		resp, err := server.Predict(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		findings := resp.GetBatchFindings().GetFindings()
		if len(findings) != len(reads) {
			t.Fatalf("got %d findings, want %d", len(findings), len(reads))
		}
		for j, finding := range findings {
			if finding.GetIsAnomalousPredict() != reads[j].anomalous {
				t.Errorf("prediction for read %d = %v, want anomaly %v", j, finding, reads[j].anomalous)
			}
		}
	}
	entries[1].SetTimestampMs(start.Add(-time.Minute).UnixMilli())
	if _, err := server.Predict(ctx, request); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("out-of-order batch error = %v, want InvalidArgument", err)
	}
	logPath := filepath.Join(t.TempDir(), "invalid.binproto")
	file, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if _, err := protodelim.MarshalTo(file, entry); err != nil {
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Predict(ctx, makeFilePredictRequest(logPath, path)); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("out-of-order file error = %v, want InvalidArgument", err)
	}
}
