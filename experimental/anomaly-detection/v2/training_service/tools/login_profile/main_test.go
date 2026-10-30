package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/proto"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/training_service/service"
)

func encodeAuthorizedLogins(t *testing.T, timestampsMs ...int64) *bufio.Reader {
	t.Helper()
	var encoded bytes.Buffer
	for _, timestampMs := range timestampsMs {
		event := &genpb.ConnectionEvent{}
		event.SetTimestampMs(timestampMs)
		event.SetClientAddress("10.20.0.11")
		event.SetDbUser("alice")
		event.SetOutcome(genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTHORIZED)
		if _, err := protodelim.MarshalTo(&encoded, event); err != nil {
			t.Fatalf("Failed to encode connection event: %v", err)
		}
	}
	return bufio.NewReader(&encoded)
}

func newTestTrainer(t *testing.T) *service.LoginProfileTrainer {
	t.Helper()
	trainer, err := service.NewLoginProfileTrainer(nil)
	if err != nil {
		t.Fatalf("NewLoginProfileTrainer() error = %v", err)
	}
	return trainer
}

func TestCountTrainingEvents(t *testing.T) {
	trainer := newTestTrainer(t)
	eventCount, err := countTrainingEvents(encodeAuthorizedLogins(t, 1000, 2000, 3000), trainer, 1000, 5000)
	if err != nil {
		t.Fatalf("countTrainingEvents() error = %v", err)
	}
	if eventCount != 3 {
		t.Errorf("countTrainingEvents() = %d, want 3", eventCount)
	}
	if got := trainer.BuildModel().GetLoginProfile().GetModelData().GetSeenDbUsers()[0].GetSuccessfulLoginCount(); got != 3 {
		t.Errorf("alice successful_login_count = %d, want 3", got)
	}
}

func TestCountTrainingEventsRejectsEventsAfterTrainingEnd(t *testing.T) {
	// The event at 5000 is exactly at the training end, so it belongs to validation.
	if _, err := countTrainingEvents(encodeAuthorizedLogins(t, 1000, 5000), newTestTrainer(t), 0, 5000); err == nil {
		t.Errorf("countTrainingEvents() error = nil, want error for an event at the training end")
	}
}

func TestCountTrainingEventsRejectsEventsBeforeTrainingStart(t *testing.T) {
	if _, err := countTrainingEvents(encodeAuthorizedLogins(t, 999, 2000), newTestTrainer(t), 1000, 5000); err == nil {
		t.Errorf("countTrainingEvents() error = nil, want error for an event before the training start")
	}
}

func TestCountTrainingEventsWithoutTrainingPeriod(t *testing.T) {
	eventCount, err := countTrainingEvents(encodeAuthorizedLogins(t, 1000, 9000), newTestTrainer(t), 0, 0)
	if err != nil || eventCount != 2 {
		t.Errorf("countTrainingEvents() = %d, %v, want 2, nil", eventCount, err)
	}
}

func TestLoadTrainingConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.textproto")
	if err := os.WriteFile(configPath, []byte(`ignored_db_users: "alloydbadmin" ignored_client_cidrs: "127.0.0.0/8"`), 0644); err != nil {
		t.Fatalf("Failed to write config: %v", err)
	}
	trainingConfig, err := loadTrainingConfig(configPath)
	if err != nil {
		t.Fatalf("loadTrainingConfig() error = %v", err)
	}
	if got := trainingConfig.GetIgnoredDbUsers(); len(got) != 1 || got[0] != "alloydbadmin" {
		t.Errorf("ignored_db_users = %v, want [alloydbadmin]", got)
	}

	emptyConfig, err := loadTrainingConfig("")
	if err != nil || len(emptyConfig.GetIgnoredDbUsers()) != 0 {
		t.Errorf("loadTrainingConfig(\"\") = %v, %v, want empty config", emptyConfig, err)
	}
	if _, err := loadTrainingConfig(filepath.Join(t.TempDir(), "missing.textproto")); err == nil {
		t.Errorf("loadTrainingConfig() error = nil, want error for a missing file")
	}
}

func TestLoadExampleTrainingConfig(t *testing.T) {
	// The checked-in settings file must parse and be accepted by the trainer.
	trainingConfig, err := loadTrainingConfig("../../../../v1/client/login_profile_training_config.textproto")
	if err != nil {
		t.Fatalf("loadTrainingConfig() error = %v", err)
	}
	if _, err := service.NewLoginProfileTrainer(trainingConfig); err != nil {
		t.Errorf("NewLoginProfileTrainer() error = %v", err)
	}
}

func TestWriteProfile(t *testing.T) {
	trainer := newTestTrainer(t)
	if _, err := countTrainingEvents(encodeAuthorizedLogins(t, 1000), trainer, 0, 0); err != nil {
		t.Fatalf("countTrainingEvents() error = %v", err)
	}
	model := trainer.BuildModel()
	outputDir := t.TempDir()
	binaryPath := filepath.Join(outputDir, "login_profile.binpb")
	textPath := filepath.Join(outputDir, "login_profile.textproto")
	if err := writeProfile(model, binaryPath, textPath); err != nil {
		t.Fatalf("writeProfile() error = %v", err)
	}

	binaryData, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatalf("Failed to read binary profile: %v", err)
	}
	readModel := &modelpb.Model{}
	if err := proto.Unmarshal(binaryData, readModel); err != nil {
		t.Fatalf("Failed to parse binary profile: %v", err)
	}
	if !proto.Equal(model, readModel) {
		t.Errorf("binary profile does not round-trip")
	}
	if info, err := os.Stat(textPath); err != nil || info.Size() == 0 {
		t.Errorf("text profile missing or empty: %v", err)
	}
}
