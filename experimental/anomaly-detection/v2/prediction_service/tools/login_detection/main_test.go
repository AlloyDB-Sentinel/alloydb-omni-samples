package main

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protodelim"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	findingpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

func TestReadConnectionEvents(t *testing.T) {
	var buffer bytes.Buffer
	for _, timestampMs := range []int64{1000, 2000, 3000} {
		event := &genpb.ConnectionEvent{}
		event.SetTimestampMs(timestampMs)
		if _, err := protodelim.MarshalTo(&buffer, event); err != nil {
			t.Fatalf("MarshalTo() error = %v", err)
		}
	}
	var gotTimestamps []int64
	eventCount, err := readConnectionEvents(bufio.NewReader(bytes.NewReader(buffer.Bytes())), func(event *genpb.ConnectionEvent) error {
		gotTimestamps = append(gotTimestamps, event.GetTimestampMs())
		return nil
	})
	if err != nil || eventCount != 3 || len(gotTimestamps) != 3 || gotTimestamps[2] != 3000 {
		t.Errorf("readConnectionEvents() = %d, %v, timestamps %v, want 3, nil, [1000 2000 3000]", eventCount, err, gotTimestamps)
	}

	// An error from the handler stops reading and is returned.
	handlerErr := errors.New("out of order")
	_, err = readConnectionEvents(bufio.NewReader(bytes.NewReader(buffer.Bytes())), func(*genpb.ConnectionEvent) error { return handlerErr })
	if !errors.Is(err, handlerErr) {
		t.Errorf("readConnectionEvents() error = %v, want %v", err, handlerErr)
	}
}

func TestWriteFlaggedFindingsCsv(t *testing.T) {
	event := &genpb.ConnectionEvent{}
	event.SetTimestampMs(1767571200000)
	event.SetClientAddress("192.0.2.45")
	event.SetDbUser("bob")
	event.SetOutcome(genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTHORIZED)
	event.SetGroundTruthProfile(genpb.AttackerProfile_ATTACKER_PROFILE_STOLEN_CREDENTIALS)
	var firedChecks []*findingpb.LoginCheckResult
	for _, check := range []modelpb.LoginCheck{modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_ADDRESS, modelpb.LoginCheck_LOGIN_CHECK_ODD_HOUR} {
		firedCheck := &findingpb.LoginCheckResult{}
		firedCheck.SetCheck(check)
		firedCheck.SetReason("reason for " + check.String())
		firedChecks = append(firedChecks, firedCheck)
	}
	finding := &findingpb.LoginFinding{}
	finding.SetEvent(event)
	finding.SetScore(3)
	finding.SetIsFlagged(true)
	finding.SetFiredChecks(firedChecks)

	csvPath := filepath.Join(t.TempDir(), "flagged.csv")
	if err := writeFlaggedFindingsCsv(csvPath, []*findingpb.LoginFinding{finding}); err != nil {
		t.Fatalf("writeFlaggedFindingsCsv() error = %v", err)
	}
	file, err := os.Open(csvPath)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer file.Close()
	rows, err := csv.NewReader(file).ReadAll()
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("CSV has %d rows, want header plus 1", len(rows))
	}
	want := []string{"2026-01-05 00:00:00.000", "192.0.2.45", "bob", "AUTHORIZED", "3", "NEW_CLIENT_ADDRESS + ODD_HOUR",
		"reason for LOGIN_CHECK_NEW_CLIENT_ADDRESS; reason for LOGIN_CHECK_ODD_HOUR", "STOLEN_CREDENTIALS"}
	for column := range want {
		if rows[1][column] != want[column] {
			t.Errorf("row column %d (%s) = %q, want %q", column, rows[0][column], rows[1][column], want[column])
		}
	}
}
