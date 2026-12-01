package main

import (
	"context"
	"path/filepath"
	"testing"

	predictionpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPredictRejectsUncalibratedNGram(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "uncalibrated.bin")
	createTestModelFile(ctx, t, path, wiringNGramBaseline(t))
	req := &predictionpb.PredictRequest{}
	req.SetModelLocation(path)
	req.SetSingleLog(predictRPCNormalEntry("A"))
	if _, err := NewPredictionServer().Predict(ctx, req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("uncalibrated prediction error: %v", err)
	}
}
