package common

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

func newLoginWindowConfig(signal modelpb.LoginWindowSignal, window time.Duration) *modelpb.LoginWindowConfig {
	windowConfig := &modelpb.LoginWindowConfig{}
	windowConfig.SetSignal(signal)
	windowConfig.SetWindow(durationpb.New(window))
	return windowConfig
}

func newLoginEvent(timestampMs int64, clientAddress, dbUser string, outcome genpb.ConnectionOutcome) *genpb.ConnectionEvent {
	event := &genpb.ConnectionEvent{}
	event.SetTimestampMs(timestampMs)
	event.SetClientAddress(clientAddress)
	event.SetDbUser(dbUser)
	event.SetOutcome(outcome)
	return event
}

const (
	authorizedOutcome = genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTHORIZED
	authFailedOutcome = genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTH_FAILED
	droppedOutcome    = genpb.ConnectionOutcome_CONNECTION_OUTCOME_DROPPED_BEFORE_AUTH
)

func TestValidateLoginWindowConfigs(t *testing.T) {
	invalidDuration := &modelpb.LoginWindowConfig{}
	invalidDuration.SetSignal(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS)
	invalidDuration.SetWindow(&durationpb.Duration{Seconds: 1, Nanos: -1})
	missingWindow := &modelpb.LoginWindowConfig{}
	missingWindow.SetSignal(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS)

	tests := []struct {
		name          string
		windowConfigs []*modelpb.LoginWindowConfig
		wantErr       bool
	}{
		{name: "no_windows"},
		{
			name: "same_signal_different_lengths",
			windowConfigs: []*modelpb.LoginWindowConfig{
				newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS, 5*time.Minute),
				newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS, 15*time.Minute),
			},
		},
		{
			name:          "unspecified_signal",
			windowConfigs: []*modelpb.LoginWindowConfig{newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_UNSPECIFIED, time.Minute)},
			wantErr:       true,
		},
		{
			name:          "unknown_signal",
			windowConfigs: []*modelpb.LoginWindowConfig{newLoginWindowConfig(modelpb.LoginWindowSignal(99), time.Minute)},
			wantErr:       true,
		},
		{name: "missing_window", windowConfigs: []*modelpb.LoginWindowConfig{missingWindow}, wantErr: true},
		{name: "malformed_window", windowConfigs: []*modelpb.LoginWindowConfig{invalidDuration}, wantErr: true},
		{
			name:          "window_too_short",
			windowConfigs: []*modelpb.LoginWindowConfig{newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS, time.Microsecond)},
			wantErr:       true,
		},
		{
			name: "duplicate_window",
			windowConfigs: []*modelpb.LoginWindowConfig{
				newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS, 15*time.Minute),
				newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS, 15*time.Minute),
			},
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateLoginWindowConfigs(test.windowConfigs)
			if (err != nil) != test.wantErr {
				t.Errorf("ValidateLoginWindowConfigs() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestLoginWindowTrackerObserve(t *testing.T) {
	windowConfigs := []*modelpb.LoginWindowConfig{
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS, time.Hour),                   // 0
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS_PER_ADDRESS, time.Hour),       // 1
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DISTINCT_USERS_PER_ADDRESS, time.Hour),      // 2
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_CONNECTIONS_PER_ADDRESS, time.Hour),         // 3
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DROPPED_CONNECTIONS_PER_ADDRESS, time.Hour), // 4
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_SUCCESSFUL_LOGINS, time.Hour),               // 5
	}
	tracker, err := NewLoginWindowTracker(windowConfigs)
	if err != nil {
		t.Fatalf("NewLoginWindowTracker() error = %v", err)
	}

	steps := []struct {
		name  string
		event *genpb.ConnectionEvent
		// Window index to expected value. Windows that do not count the event are absent.
		want map[int]int64
	}{
		{
			name:  "alice_logs_in",
			event: newLoginEvent(1000, "10.20.0.11", "alice", authorizedOutcome),
			want:  map[int]int64{2: 1, 3: 1, 5: 1},
		},
		{
			name:  "spray_fails_root",
			event: newLoginEvent(2000, "198.51.100.77", "root", authFailedOutcome),
			want:  map[int]int64{0: 1, 1: 1, 2: 1, 3: 1},
		},
		{
			name:  "spray_fails_admin",
			event: newLoginEvent(3000, "198.51.100.77", "admin", authFailedOutcome),
			want:  map[int]int64{0: 2, 1: 2, 2: 2, 3: 2},
		},
		{
			// Dropped connections never name a user, so distinct users is not counted.
			name:  "scanner_drops",
			event: newLoginEvent(4000, "203.0.113.9", "", droppedOutcome),
			want:  map[int]int64{3: 1, 4: 1},
		},
		{
			// Database-wide failed logins includes the spray; per-address counts start fresh for this address.
			name:  "alice_typo",
			event: newLoginEvent(5000, "10.20.0.11", "alice", authFailedOutcome),
			want:  map[int]int64{0: 3, 1: 1, 2: 1, 3: 2},
		},
	}
	for _, step := range steps {
		observations, err := tracker.Observe(step.event)
		if err != nil {
			t.Fatalf("%s: Observe() error = %v", step.name, err)
		}
		got := make(map[int]int64)
		for _, observation := range observations {
			got[observation.WindowIndex] = observation.Value
		}
		if len(got) != len(step.want) {
			t.Errorf("%s: Observe() = %v, want %v", step.name, got, step.want)
			continue
		}
		for windowIndex, wantValue := range step.want {
			if got[windowIndex] != wantValue {
				t.Errorf("%s: Observe() = %v, want %v", step.name, got, step.want)
				break
			}
		}
	}
}

func TestLoginWindowTrackerRejectsOutOfOrderEvents(t *testing.T) {
	tracker, err := NewLoginWindowTracker([]*modelpb.LoginWindowConfig{
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_SUCCESSFUL_LOGINS, time.Hour),
	})
	if err != nil {
		t.Fatalf("NewLoginWindowTracker() error = %v", err)
	}
	if _, err := tracker.Observe(newLoginEvent(5000, "10.20.0.11", "alice", authorizedOutcome)); err != nil {
		t.Fatalf("Observe() error = %v", err)
	}
	if _, err := tracker.Observe(newLoginEvent(4000, "10.20.0.12", "bob", authorizedOutcome)); err == nil {
		t.Errorf("Observe() error = nil, want error for an event earlier than the last database-wide event")
	}
}

func TestNewLoginWindowTrackerRejectsInvalidConfig(t *testing.T) {
	if _, err := NewLoginWindowTracker([]*modelpb.LoginWindowConfig{
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_UNSPECIFIED, time.Hour),
	}); err == nil {
		t.Errorf("NewLoginWindowTracker() error = nil, want error")
	}
}

func TestLoginWindowTrackerObserveAndGetAllValues(t *testing.T) {
	tracker, err := NewLoginWindowTracker([]*modelpb.LoginWindowConfig{
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS, time.Hour),
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS_PER_ADDRESS, time.Hour),
		newLoginWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DROPPED_CONNECTIONS_PER_ADDRESS, time.Hour),
	})
	if err != nil {
		t.Fatalf("NewLoginWindowTracker() error = %v", err)
	}
	for _, timestampMs := range []int64{1000, 2000, 3000} {
		if _, err := tracker.ObserveAndGetAllValues(newLoginEvent(timestampMs, "198.51.100.23", "postgres", authFailedOutcome)); err != nil {
			t.Fatalf("ObserveAndGetAllValues() error = %v", err)
		}
	}

	// The successful login is not a failure, but still sees the 3 failures from its address before it.
	got, err := tracker.ObserveAndGetAllValues(newLoginEvent(4000, "198.51.100.23", "postgres", authorizedOutcome))
	if err != nil {
		t.Fatalf("ObserveAndGetAllValues() error = %v", err)
	}
	want := []int64{3, 3, 0}
	for windowIndex := range want {
		if got[windowIndex] != want[windowIndex] {
			t.Errorf("ObserveAndGetAllValues() = %v, want %v", got, want)
			break
		}
	}

	// Another address sees the database-wide failures but none of its own.
	got, err = tracker.ObserveAndGetAllValues(newLoginEvent(5000, "10.20.0.11", "alice", authorizedOutcome))
	if err != nil {
		t.Fatalf("ObserveAndGetAllValues() error = %v", err)
	}
	want = []int64{3, 0, 0}
	for windowIndex := range want {
		if got[windowIndex] != want[windowIndex] {
			t.Errorf("ObserveAndGetAllValues() for another address = %v, want %v", got, want)
			break
		}
	}
}
