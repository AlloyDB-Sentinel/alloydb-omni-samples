package service

import (
	"math"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/types/known/durationpb"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

var loginProfileStartTime = time.Date(2026, time.October, 5, 0, 0, 0, 0, time.UTC)

func newConnectionEvent(offset time.Duration, clientAddress, dbUser string, outcome genpb.ConnectionOutcome) *genpb.ConnectionEvent {
	event := &genpb.ConnectionEvent{}
	event.SetTimestampMs(loginProfileStartTime.Add(offset).UnixMilli())
	event.SetClientAddress(clientAddress)
	event.SetDbUser(dbUser)
	event.SetOutcome(outcome)
	return event
}

const (
	authorized = genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTHORIZED
	authFailed = genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTH_FAILED
	dropped    = genpb.ConnectionOutcome_CONNECTION_OUTCOME_DROPPED_BEFORE_AUTH
)

func TestNewLoginProfileTrainer(t *testing.T) {
	tests := []struct {
		name               string
		ignoredClientCidrs []string
		wantErr            bool
	}{
		{name: "no_ignored_ranges"},
		{name: "valid_ignored_ranges", ignoredClientCidrs: []string{"127.0.0.0/8", "::1/128"}},
		{name: "invalid_ignored_range", ignoredClientCidrs: []string{"127.0.0.0/33"}, wantErr: true},
		{name: "address_without_prefix_length", ignoredClientCidrs: []string{"127.0.0.1"}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := &modelpb.LoginProfileTrainingConfig{}
			config.SetIgnoredClientCidrs(test.ignoredClientCidrs)
			_, err := NewLoginProfileTrainer(config)
			if (err != nil) != test.wantErr {
				t.Errorf("NewLoginProfileTrainer() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
	if _, err := NewLoginProfileTrainer(nil); err != nil {
		t.Errorf("NewLoginProfileTrainer(nil) error = %v, want nil", err)
	}
}

func TestLoginProfileTrainerBuildModel(t *testing.T) {
	config := &modelpb.LoginProfileTrainingConfig{}
	config.SetIgnoredDbUsers([]string{"alloydbadmin"})
	config.SetIgnoredClientCidrs([]string{"127.0.0.0/8"})
	trainer, err := NewLoginProfileTrainer(config)
	if err != nil {
		t.Fatalf("NewLoginProfileTrainer() error = %v", err)
	}

	events := []*genpb.ConnectionEvent{
		// Hour 0: alice twice, bob once from his second address.
		newConnectionEvent(10*time.Minute, "10.20.0.11", "alice", authorized),
		newConnectionEvent(20*time.Minute, "10.20.0.11", "alice", authorized),
		newConnectionEvent(30*time.Minute, "10.20.4.7", "bob", authorized),
		// Hour 1: an attacker sprays three users from one address, all failing.
		newConnectionEvent(1*time.Hour+1*time.Minute, "198.51.100.77", "alice", authFailed),
		newConnectionEvent(1*time.Hour+2*time.Minute, "198.51.100.77", "root", authFailed),
		newConnectionEvent(1*time.Hour+3*time.Minute, "198.51.100.77", "admin", authFailed),
		// Hour 2 is empty. Hour 3: a scanner drops before authenticating, then alice again.
		newConnectionEvent(3*time.Hour+5*time.Minute, "203.0.113.9", "", dropped),
		newConnectionEvent(3*time.Hour+50*time.Minute, "10.20.0.11", "alice", authorized),
		// Ignored: the health agent by user, and a local address by range.
		newConnectionEvent(15*time.Minute, "10.99.0.1", "alloydbadmin", authorized),
		newConnectionEvent(16*time.Minute, "127.0.0.1", "postgres", authorized),
	}
	for _, event := range events {
		trainer.Count(event)
	}
	model := trainer.BuildModel()
	profile := model.GetLoginProfile().GetModelData()

	t.Run("seen_lists_only_include_successful_logins", func(t *testing.T) {
		var gotAddresses []string
		for _, seenAddress := range profile.GetSeenClientAddresses() {
			gotAddresses = append(gotAddresses, seenAddress.GetClientAddress())
		}
		if diff := cmp.Diff([]string{"10.20.0.11", "10.20.4.7"}, gotAddresses); diff != "" {
			t.Errorf("seen_client_addresses mismatch (-want +got):\n%s", diff)
		}
		var gotUsers []string
		for _, seenUser := range profile.GetSeenDbUsers() {
			gotUsers = append(gotUsers, seenUser.GetDbUser())
		}
		if diff := cmp.Diff([]string{"alice", "bob"}, gotUsers); diff != "" {
			t.Errorf("seen_db_users mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("seen_history_counts_and_times", func(t *testing.T) {
		alice := profile.GetSeenDbUsers()[0]
		if alice.GetSuccessfulLoginCount() != 3 {
			t.Errorf("alice successful_login_count = %d, want 3", alice.GetSuccessfulLoginCount())
		}
		if got, want := alice.GetFirstSeen().AsTime(), loginProfileStartTime.Add(10*time.Minute); !got.Equal(want) {
			t.Errorf("alice first_seen = %v, want %v", got, want)
		}
		if got, want := alice.GetLastSeen().AsTime(), loginProfileStartTime.Add(3*time.Hour+50*time.Minute); !got.Equal(want) {
			t.Errorf("alice last_seen = %v, want %v", got, want)
		}
	})

	t.Run("hour_of_day", func(t *testing.T) {
		want := make([]int64, 24)
		want[0] = 3
		want[3] = 1
		if diff := cmp.Diff(want, profile.GetSuccessfulLoginsByHourOfDay()); diff != "" {
			t.Errorf("successful_logins_by_hour_of_day mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("hourly_stats_include_empty_hours", func(t *testing.T) {
		if profile.GetTrainingHours() != 4 {
			t.Errorf("training_hours = %d, want 4", profile.GetTrainingHours())
		}
		// Successful logins per hour are 3, 0, 0, 1.
		successful := profile.GetSuccessfulLoginsPerHour()
		if successful.GetMean() != 1.0 || successful.GetMax() != 3 {
			t.Errorf("successful_logins_per_hour = %v, want mean 1.0 and max 3", successful)
		}
		if want := math.Sqrt(1.5); math.Abs(successful.GetStdDev()-want) > 1e-9 {
			t.Errorf("successful_logins_per_hour std_dev = %v, want %v", successful.GetStdDev(), want)
		}
		// Failed logins per hour are 0, 3, 0, 0. Dropped connections are 0, 0, 0, 1.
		if failed := profile.GetFailedLoginsPerHour(); failed.GetMean() != 0.75 || failed.GetMax() != 3 {
			t.Errorf("failed_logins_per_hour = %v, want mean 0.75 and max 3", failed)
		}
		if droppedStats := profile.GetDroppedConnectionsPerHour(); droppedStats.GetMean() != 0.25 || droppedStats.GetMax() != 1 {
			t.Errorf("dropped_connections_per_hour = %v, want mean 0.25 and max 1", droppedStats)
		}
	})

	t.Run("distinct_users_per_address_counts_failed_attempts", func(t *testing.T) {
		if got := profile.GetMaxDistinctUsersPerAddressPerHour(); got != 3 {
			t.Errorf("max_distinct_users_per_address_per_hour = %d, want 3", got)
		}
	})

	t.Run("metadata_excludes_ignored_events", func(t *testing.T) {
		if got := model.GetMetadata().GetTotalLogEntriesProcessed(); got != 8 {
			t.Errorf("total_log_entries_processed = %d, want 8", got)
		}
		if model.GetLoginProfile().GetConfig().GetIgnoredDbUsers()[0] != "alloydbadmin" {
			t.Errorf("model config was not stored with the profile")
		}
	})
}

func TestLoginProfileTrainerTrainingPeriodIncludesQuietEdgeHours(t *testing.T) {
	trainer, err := NewLoginProfileTrainer(nil)
	if err != nil {
		t.Fatalf("NewLoginProfileTrainer() error = %v", err)
	}
	// A 6-hour training period with logins only in hours 2 and 3.
	if err := trainer.SetTrainingPeriod(loginProfileStartTime.UnixMilli(), loginProfileStartTime.Add(6*time.Hour).UnixMilli()); err != nil {
		t.Fatalf("SetTrainingPeriod() error = %v", err)
	}
	trainer.Count(newConnectionEvent(2*time.Hour+10*time.Minute, "10.20.0.11", "alice", authorized))
	trainer.Count(newConnectionEvent(3*time.Hour+10*time.Minute, "10.20.0.11", "alice", authorized))
	trainer.Count(newConnectionEvent(3*time.Hour+20*time.Minute, "10.20.0.11", "alice", authorized))

	profile := trainer.BuildModel().GetLoginProfile().GetModelData()
	if got := profile.GetTrainingHours(); got != 6 {
		t.Errorf("training_hours = %d, want 6 (the full period, not just hours 2 to 3)", got)
	}
	// Successful logins per hour are 0, 0, 1, 2, 0, 0.
	if got := profile.GetSuccessfulLoginsPerHour().GetMean(); got != 0.5 {
		t.Errorf("successful_logins_per_hour mean = %v, want 0.5", got)
	}
}

func TestLoginProfileTrainerTrainingPeriodWithNoEvents(t *testing.T) {
	trainer, err := NewLoginProfileTrainer(nil)
	if err != nil {
		t.Fatalf("NewLoginProfileTrainer() error = %v", err)
	}
	if err := trainer.SetTrainingPeriod(0, 3*millisecondsPerHour); err != nil {
		t.Fatalf("SetTrainingPeriod() error = %v", err)
	}
	profile := trainer.BuildModel().GetLoginProfile().GetModelData()
	if profile.GetTrainingHours() != 3 || profile.GetSuccessfulLoginsPerHour().GetMean() != 0 {
		t.Errorf("profile = %v, want 3 training hours with zero logins", profile)
	}
}

func TestLoginProfileTrainerSetTrainingPeriodRejectsEmptyPeriod(t *testing.T) {
	trainer, err := NewLoginProfileTrainer(nil)
	if err != nil {
		t.Fatalf("NewLoginProfileTrainer() error = %v", err)
	}
	if err := trainer.SetTrainingPeriod(1000, 1000); err == nil {
		t.Errorf("SetTrainingPeriod(1000, 1000) error = nil, want error")
	}
}

func TestLoginProfileTrainerWindowStats(t *testing.T) {
	config := &modelpb.LoginProfileTrainingConfig{}
	config.SetIgnoredDbUsers([]string{"alloydbadmin"})
	config.SetWindows([]*modelpb.LoginWindowConfig{
		newWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS_PER_ADDRESS, 15*time.Minute),
		newWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_SUCCESSFUL_LOGINS, time.Hour),
		newWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DROPPED_CONNECTIONS_PER_ADDRESS, time.Hour),
	})
	trainer, err := NewLoginProfileTrainer(config)
	if err != nil {
		t.Fatalf("NewLoginProfileTrainer() error = %v", err)
	}
	events := []*genpb.ConnectionEvent{
		newConnectionEvent(1*time.Minute, "10.20.0.11", "alice", authFailed),
		newConnectionEvent(2*time.Minute, "10.20.0.11", "alice", authFailed),
		newConnectionEvent(3*time.Minute, "10.20.0.11", "alice", authorized),
		// Ignored, so it must not reach any window.
		newConnectionEvent(4*time.Minute, "127.0.0.1", "alloydbadmin", authFailed),
		newConnectionEvent(30*time.Minute, "10.20.0.11", "alice", authFailed),
		newConnectionEvent(40*time.Minute, "10.20.0.12", "bob", authorized),
	}
	for _, event := range events {
		if err := trainer.Count(event); err != nil {
			t.Fatalf("Count() error = %v", err)
		}
	}
	windowStats := trainer.BuildModel().GetLoginProfile().GetModelData().GetWindowStats()
	if len(windowStats) != 3 {
		t.Fatalf("window_stats has %d entries, want 3", len(windowStats))
	}

	// alice's failures from 10.20.0.11 read 1, 2, then 1 again after the first two left the 15-minute window.
	failedPerAddress := windowStats[0]
	if failedPerAddress.GetWindow().GetSignal() != modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS_PER_ADDRESS {
		t.Errorf("window_stats[0] signal = %v, want FAILED_LOGINS_PER_ADDRESS", failedPerAddress.GetWindow().GetSignal())
	}
	if failedPerAddress.GetObservationCount() != 3 || failedPerAddress.GetMax() != 2 {
		t.Errorf("failed logins per address stats = %v, want 3 observations and max 2", failedPerAddress)
	}
	if want := 4.0 / 3.0; math.Abs(failedPerAddress.GetMean()-want) > 1e-9 {
		t.Errorf("failed logins per address mean = %v, want %v", failedPerAddress.GetMean(), want)
	}
	if want := math.Sqrt(2.0 / 9.0); math.Abs(failedPerAddress.GetStdDev()-want) > 1e-9 {
		t.Errorf("failed logins per address std_dev = %v, want %v", failedPerAddress.GetStdDev(), want)
	}

	// Successful logins database-wide read 1, then 2 within the hour.
	if successful := windowStats[1]; successful.GetObservationCount() != 2 || successful.GetMean() != 1.5 || successful.GetMax() != 2 {
		t.Errorf("successful logins stats = %v, want 2 observations, mean 1.5, max 2", successful)
	}
	// No dropped connections in training: the window is kept with zero observations.
	if droppedStats := windowStats[2]; droppedStats.GetObservationCount() != 0 || droppedStats.GetMax() != 0 {
		t.Errorf("dropped connections stats = %v, want no observations", droppedStats)
	}
}

func TestLoginProfileTrainerCountRejectsOutOfOrderEvents(t *testing.T) {
	config := &modelpb.LoginProfileTrainingConfig{}
	config.SetWindows([]*modelpb.LoginWindowConfig{
		newWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_SUCCESSFUL_LOGINS, time.Hour),
	})
	trainer, err := NewLoginProfileTrainer(config)
	if err != nil {
		t.Fatalf("NewLoginProfileTrainer() error = %v", err)
	}
	if err := trainer.Count(newConnectionEvent(2*time.Hour, "10.20.0.11", "alice", authorized)); err != nil {
		t.Fatalf("Count() error = %v", err)
	}
	if err := trainer.Count(newConnectionEvent(1*time.Hour, "10.20.0.12", "bob", authorized)); err == nil {
		t.Errorf("Count() error = nil, want error for an out-of-order event")
	}
	// The rejected event is not counted anywhere.
	if users := trainer.BuildModel().GetLoginProfile().GetModelData().GetSeenDbUsers(); len(users) != 1 {
		t.Errorf("seen_db_users = %v, want only alice", users)
	}
}

func TestNewLoginProfileTrainerRejectsInvalidWindow(t *testing.T) {
	config := &modelpb.LoginProfileTrainingConfig{}
	config.SetWindows([]*modelpb.LoginWindowConfig{
		newWindowConfig(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_UNSPECIFIED, time.Hour),
	})
	if _, err := NewLoginProfileTrainer(config); err == nil {
		t.Errorf("NewLoginProfileTrainer() error = nil, want error for an unspecified window signal")
	}
}

func newWindowConfig(signal modelpb.LoginWindowSignal, window time.Duration) *modelpb.LoginWindowConfig {
	windowConfig := &modelpb.LoginWindowConfig{}
	windowConfig.SetSignal(signal)
	windowConfig.SetWindow(durationpb.New(window))
	return windowConfig
}

func TestLoginProfileTrainerEmpty(t *testing.T) {
	trainer, err := NewLoginProfileTrainer(nil)
	if err != nil {
		t.Fatalf("NewLoginProfileTrainer() error = %v", err)
	}
	profile := trainer.BuildModel().GetLoginProfile().GetModelData()
	if len(profile.GetSeenClientAddresses()) != 0 || profile.GetTrainingHours() != 0 {
		t.Errorf("empty profile = %v, want no seen addresses and 0 training hours", profile)
	}
	if got := len(profile.GetSuccessfulLoginsByHourOfDay()); got != 24 {
		t.Errorf("successful_logins_by_hour_of_day has %d entries, want 24", got)
	}
}

func TestFloorDiv(t *testing.T) {
	tests := []struct{ dividend, divisor, want int64 }{
		{7, 2, 3},
		{-7, 2, -4},
		{-8, 2, -4},
		{0, 5, 0},
	}
	for _, test := range tests {
		if got := floorDiv(test.dividend, test.divisor); got != test.want {
			t.Errorf("floorDiv(%d, %d) = %d, want %d", test.dividend, test.divisor, got, test.want)
		}
	}
}
