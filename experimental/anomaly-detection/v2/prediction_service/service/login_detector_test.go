package service

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

// 2026-01-05 00:00:00 UTC, a Monday.
const detectionStartMs = int64(1767571200000)

func newDetectorWindowStats(signal modelpb.LoginWindowSignal, window time.Duration, mean, stdDev float64) *modelpb.LoginWindowStats {
	windowConfig := &modelpb.LoginWindowConfig{}
	windowConfig.SetSignal(signal)
	windowConfig.SetWindow(durationpb.New(window))
	stats := &modelpb.LoginWindowStats{}
	stats.SetWindow(windowConfig)
	stats.SetMean(mean)
	stats.SetStdDev(stdDev)
	return stats
}

// newDetectorTestProfile returns a profile where alice and bob log in from 10.20.0.11 and 10.20.0.12,
// almost always between 12:00 and 23:59 UTC.
func newDetectorTestProfile() *modelpb.Model {
	profile := &modelpb.LoginProfileModel{}
	var seenAddresses []*modelpb.SeenClientAddress
	for _, clientAddress := range []string{"10.20.0.11", "10.20.0.12"} {
		seenAddress := &modelpb.SeenClientAddress{}
		seenAddress.SetClientAddress(clientAddress)
		seenAddresses = append(seenAddresses, seenAddress)
	}
	profile.SetSeenClientAddresses(seenAddresses)
	var seenUsers []*modelpb.SeenDbUser
	for _, dbUser := range []string{"alice", "bob"} {
		seenUser := &modelpb.SeenDbUser{}
		seenUser.SetDbUser(dbUser)
		seenUsers = append(seenUsers, seenUser)
	}
	profile.SetSeenDbUsers(seenUsers)
	loginsByHourOfDay := make([]int64, hoursPerDay)
	for hour := 12; hour < hoursPerDay; hour++ {
		loginsByHourOfDay[hour] = 500
	}
	profile.SetSuccessfulLoginsByHourOfDay(loginsByHourOfDay)

	windowStats := []*modelpb.LoginWindowStats{
		newDetectorWindowStats(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS, 15*time.Minute, 1, 0.5),
		newDetectorWindowStats(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS_PER_ADDRESS, 15*time.Minute, 1, 0),
		newDetectorWindowStats(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DISTINCT_USERS_PER_ADDRESS, time.Hour, 1, 0),
		newDetectorWindowStats(modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DROPPED_CONNECTIONS_PER_ADDRESS, time.Hour, 0, 0),
	}
	profile.SetWindowStats(windowStats)

	trainingConfig := &modelpb.LoginProfileTrainingConfig{}
	trainingConfig.SetIgnoredDbUsers([]string{"alloydbadmin"})
	trainingConfig.SetIgnoredClientCidrs([]string{"127.0.0.0/8"})
	var windows []*modelpb.LoginWindowConfig
	for _, stats := range windowStats {
		windows = append(windows, stats.GetWindow())
	}
	trainingConfig.SetWindows(windows)

	scenario := &modelpb.LoginProfileScenario{}
	scenario.SetModelData(profile)
	scenario.SetConfig(trainingConfig)
	model := &modelpb.Model{}
	model.SetLoginProfile(scenario)
	return model
}

func newSeenCheckConfig(weight float64) *modelpb.LoginSeenCheckConfig {
	checkConfig := &modelpb.LoginSeenCheckConfig{}
	checkConfig.SetEnabled(true)
	checkConfig.SetWeight(weight)
	return checkConfig
}

func newWindowCheckConfig(weight, stdDevMultiplier float64, minCount int64) *modelpb.LoginWindowCheckConfig {
	checkConfig := &modelpb.LoginWindowCheckConfig{}
	checkConfig.SetEnabled(true)
	checkConfig.SetWeight(weight)
	checkConfig.SetStdDevMultiplier(stdDevMultiplier)
	checkConfig.SetMinCount(minCount)
	return checkConfig
}

// newDetectorTestConfig matches the starting values in v1/client/login_detection_config.textproto.
func newDetectorTestConfig() *modelpb.LoginDetectionConfig {
	config := &modelpb.LoginDetectionConfig{}
	config.SetAlertLine(3)
	config.SetNewClientAddress(newSeenCheckConfig(2))
	config.SetNewDbUser(newSeenCheckConfig(3))
	oddHour := &modelpb.LoginOddHourCheckConfig{}
	oddHour.SetEnabled(true)
	oddHour.SetWeight(1)
	oddHour.SetMaxHourShare(0.01)
	config.SetOddHour(oddHour)
	config.SetFailedLoginBurst(newWindowCheckConfig(2, 4, 5))
	config.SetFailedLoginsPerAddress(newWindowCheckConfig(2, 4, 5))
	config.SetDistinctUsersPerAddress(newWindowCheckConfig(3, 4, 3))
	config.SetScanner(newWindowCheckConfig(3, 0, 1))
	return config
}

func newDetectorEvent(minutesAfterStart int64, hourOfDay int, clientAddress, dbUser string, outcome genpb.ConnectionOutcome) *genpb.ConnectionEvent {
	event := &genpb.ConnectionEvent{}
	event.SetTimestampMs(detectionStartMs + int64(hourOfDay)*int64(time.Hour/time.Millisecond) + minutesAfterStart*int64(time.Minute/time.Millisecond))
	event.SetClientAddress(clientAddress)
	event.SetDbUser(dbUser)
	event.SetOutcome(outcome)
	return event
}

func firedCheckNames(t *testing.T, detector *LoginDetector, event *genpb.ConnectionEvent) ([]modelpb.LoginCheck, float64, bool) {
	t.Helper()
	finding, err := detector.Judge(event)
	if err != nil {
		t.Fatalf("Judge() error = %v", err)
	}
	var checks []modelpb.LoginCheck
	for _, firedCheck := range finding.GetFiredChecks() {
		if firedCheck.GetReason() == "" {
			t.Errorf("Judge() fired %v with no reason", firedCheck.GetCheck())
		}
		checks = append(checks, firedCheck.GetCheck())
	}
	return checks, finding.GetScore(), finding.GetIsFlagged()
}

func equalChecks(got, want []modelpb.LoginCheck) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

const (
	authorized = genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTHORIZED
	authFailed = genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTH_FAILED
	dropped    = genpb.ConnectionOutcome_CONNECTION_OUTCOME_DROPPED_BEFORE_AUTH
)

func TestLoginDetectorSingleEventChecks(t *testing.T) {
	tests := []struct {
		name        string
		event       *genpb.ConnectionEvent
		wantChecks  []modelpb.LoginCheck
		wantScore   float64
		wantFlagged bool
	}{
		{
			name:  "normal_login",
			event: newDetectorEvent(0, 14, "10.20.0.11", "alice", authorized),
		},
		{
			name:       "known_user_from_new_address",
			event:      newDetectorEvent(0, 14, "192.0.2.45", "bob", authorized),
			wantChecks: []modelpb.LoginCheck{modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_ADDRESS},
			wantScore:  2,
		},
		{
			name:        "new_user_from_known_address",
			event:       newDetectorEvent(0, 14, "10.20.0.12", "svc_backup2", authorized),
			wantChecks:  []modelpb.LoginCheck{modelpb.LoginCheck_LOGIN_CHECK_NEW_DB_USER},
			wantScore:   3,
			wantFlagged: true,
		},
		{
			name:       "known_user_at_odd_hour",
			event:      newDetectorEvent(0, 4, "10.20.0.11", "alice", authorized),
			wantChecks: []modelpb.LoginCheck{modelpb.LoginCheck_LOGIN_CHECK_ODD_HOUR},
			wantScore:  1,
		},
		{
			name:  "stolen_password_at_odd_hour",
			event: newDetectorEvent(0, 4, "192.0.2.45", "bob", authorized),
			wantChecks: []modelpb.LoginCheck{
				modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_ADDRESS,
				modelpb.LoginCheck_LOGIN_CHECK_ODD_HOUR,
			},
			wantScore:   3,
			wantFlagged: true,
		},
		{
			name:  "scanner_drop",
			event: newDetectorEvent(0, 14, "203.0.113.9", "", dropped),
			wantChecks: []modelpb.LoginCheck{
				modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_ADDRESS,
				modelpb.LoginCheck_LOGIN_CHECK_SCANNER,
			},
			wantScore:   5,
			wantFlagged: true,
		},
		{
			// A known address that drops a connection is a flaky client, not a scanner.
			name:  "known_address_drop",
			event: newDetectorEvent(0, 14, "10.20.0.11", "", dropped),
		},
		{
			name:  "ignored_health_agent",
			event: newDetectorEvent(0, 4, "127.0.0.1", "alloydbadmin", authorized),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			detector, err := NewLoginDetector(newDetectorTestProfile(), newDetectorTestConfig())
			if err != nil {
				t.Fatalf("NewLoginDetector() error = %v", err)
			}
			gotChecks, gotScore, gotFlagged := firedCheckNames(t, detector, test.event)
			if !equalChecks(gotChecks, test.wantChecks) {
				t.Errorf("fired checks = %v, want %v", gotChecks, test.wantChecks)
			}
			if gotScore != test.wantScore || gotFlagged != test.wantFlagged {
				t.Errorf("score, flagged = %v, %v, want %v, %v", gotScore, gotFlagged, test.wantScore, test.wantFlagged)
			}
		})
	}
}

func TestLoginDetectorIgnoredEventIsMarked(t *testing.T) {
	detector, err := NewLoginDetector(newDetectorTestProfile(), newDetectorTestConfig())
	if err != nil {
		t.Fatalf("NewLoginDetector() error = %v", err)
	}
	finding, err := detector.Judge(newDetectorEvent(0, 4, "127.0.0.1", "alloydbadmin", authorized))
	if err != nil {
		t.Fatalf("Judge() error = %v", err)
	}
	if !finding.GetIsIgnored() || finding.GetIsFlagged() {
		t.Errorf("Judge() is_ignored, is_flagged = %v, %v, want true, false", finding.GetIsIgnored(), finding.GetIsFlagged())
	}
}

func TestLoginDetectorWindowChecks(t *testing.T) {
	detector, err := NewLoginDetector(newDetectorTestProfile(), newDetectorTestConfig())
	if err != nil {
		t.Fatalf("NewLoginDetector() error = %v", err)
	}
	// Thresholds: burst max(5, ceil(1 + 4*0.5)) = 5, per address max(5, 1) = 5, distinct users max(3, 1) = 3.
	// Known address and user, so only window checks can fire.
	for minute := int64(0); minute < 4; minute++ {
		gotChecks, _, _ := firedCheckNames(t, detector, newDetectorEvent(minute, 14, "10.20.0.11", "alice", authFailed))
		if len(gotChecks) != 0 {
			t.Errorf("failure %d fired %v, want nothing below the threshold", minute+1, gotChecks)
		}
	}
	gotChecks, gotScore, gotFlagged := firedCheckNames(t, detector, newDetectorEvent(4, 14, "10.20.0.11", "alice", authFailed))
	wantChecks := []modelpb.LoginCheck{
		modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGIN_BURST,
		modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGINS_PER_ADDRESS,
	}
	if !equalChecks(gotChecks, wantChecks) || gotScore != 4 || !gotFlagged {
		t.Errorf("fifth failure = %v, score %v, flagged %v, want %v, 4, true", gotChecks, gotScore, gotFlagged, wantChecks)
	}

	// The successful login right after still sees the 5 failures from its address, but a database-wide
	// burst is not blamed on a success.
	gotChecks, _, _ = firedCheckNames(t, detector, newDetectorEvent(5, 14, "10.20.0.11", "alice", authorized))
	wantChecks = []modelpb.LoginCheck{modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGINS_PER_ADDRESS}
	if !equalChecks(gotChecks, wantChecks) {
		t.Errorf("success after failures fired %v, want %v", gotChecks, wantChecks)
	}

	// Another user logging in meanwhile from their own address is untouched by the burst.
	gotChecks, _, _ = firedCheckNames(t, detector, newDetectorEvent(5, 14, "10.20.0.12", "bob", authorized))
	if len(gotChecks) != 0 {
		t.Errorf("bystander login fired %v, want nothing", gotChecks)
	}

	// Third distinct user from one address within an hour.
	firedCheckNames(t, detector, newDetectorEvent(6, 14, "10.20.0.12", "alice", authFailed))
	gotChecks, _, _ = firedCheckNames(t, detector, newDetectorEvent(7, 14, "10.20.0.12", "carol", authFailed))
	if !containsCheck(gotChecks, modelpb.LoginCheck_LOGIN_CHECK_DISTINCT_USERS_PER_ADDRESS) {
		t.Errorf("third user from one address fired %v, want DISTINCT_USERS_PER_ADDRESS", gotChecks)
	}
}

func containsCheck(checks []modelpb.LoginCheck, wantCheck modelpb.LoginCheck) bool {
	for _, check := range checks {
		if check == wantCheck {
			return true
		}
	}
	return false
}

func TestLoginDetectorWarmUpFillsWindows(t *testing.T) {
	detector, err := NewLoginDetector(newDetectorTestProfile(), newDetectorTestConfig())
	if err != nil {
		t.Fatalf("NewLoginDetector() error = %v", err)
	}
	for minute := int64(0); minute < 4; minute++ {
		if err := detector.WarmUp(newDetectorEvent(minute, 14, "10.20.0.11", "alice", authFailed)); err != nil {
			t.Fatalf("WarmUp() error = %v", err)
		}
	}
	gotChecks, _, _ := firedCheckNames(t, detector, newDetectorEvent(4, 14, "10.20.0.11", "alice", authFailed))
	if !containsCheck(gotChecks, modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGINS_PER_ADDRESS) {
		t.Errorf("first scored failure after 4 warm-up failures fired %v, want FAILED_LOGINS_PER_ADDRESS", gotChecks)
	}
}

func TestLoginDetectorDisabledCheckNeverFires(t *testing.T) {
	config := newDetectorTestConfig()
	config.GetNewDbUser().SetEnabled(false)
	detector, err := NewLoginDetector(newDetectorTestProfile(), config)
	if err != nil {
		t.Fatalf("NewLoginDetector() error = %v", err)
	}
	gotChecks, _, gotFlagged := firedCheckNames(t, detector, newDetectorEvent(0, 14, "10.20.0.12", "svc_backup2", authorized))
	if len(gotChecks) != 0 || gotFlagged {
		t.Errorf("fired %v, flagged %v, want nothing with new_db_user disabled", gotChecks, gotFlagged)
	}
}

func TestLoginDetectorDoesNotReadLabels(t *testing.T) {
	detector, err := NewLoginDetector(newDetectorTestProfile(), newDetectorTestConfig())
	if err != nil {
		t.Fatalf("NewLoginDetector() error = %v", err)
	}
	unlabeled := newDetectorEvent(0, 14, "10.20.0.11", "alice", authorized)
	labeled := proto.Clone(unlabeled).(*genpb.ConnectionEvent)
	labeled.SetTimestampMs(unlabeled.GetTimestampMs() + 1)
	labeled.SetIsGroundTruthAnomalous(true)
	labeled.SetGroundTruthProfile(genpb.AttackerProfile_ATTACKER_PROFILE_STOLEN_CREDENTIALS)
	_, unlabeledScore, _ := firedCheckNames(t, detector, unlabeled)
	_, labeledScore, _ := firedCheckNames(t, detector, labeled)
	if unlabeledScore != labeledScore {
		t.Errorf("labeled score %v != unlabeled score %v, want labels to have no effect", labeledScore, unlabeledScore)
	}
}

func TestLoginDetectorPicksConfiguredWindow(t *testing.T) {
	config := newDetectorTestConfig()
	config.GetFailedLoginsPerAddress().SetWindow(durationpb.New(time.Hour))
	if _, err := NewLoginDetector(newDetectorTestProfile(), config); err == nil {
		t.Errorf("NewLoginDetector() error = nil, want error for a window the profile does not have")
	}
	config.GetFailedLoginsPerAddress().SetWindow(durationpb.New(15 * time.Minute))
	if _, err := NewLoginDetector(newDetectorTestProfile(), config); err != nil {
		t.Errorf("NewLoginDetector() error = %v, want nil for a window the profile has", err)
	}
}

func TestNewLoginDetectorRejectsInvalidSetup(t *testing.T) {
	tests := []struct {
		name         string
		model        *modelpb.Model
		changeConfig func(*modelpb.LoginDetectionConfig)
	}{
		{name: "wrong_scenario", model: &modelpb.Model{}},
		{name: "zero_alert_line", changeConfig: func(config *modelpb.LoginDetectionConfig) { config.SetAlertLine(0) }},
		{name: "negative_weight", changeConfig: func(config *modelpb.LoginDetectionConfig) { config.GetNewDbUser().SetWeight(-1) }},
		{name: "hour_share_above_one", changeConfig: func(config *modelpb.LoginDetectionConfig) { config.GetOddHour().SetMaxHourShare(1.5) }},
		{name: "negative_multiplier", changeConfig: func(config *modelpb.LoginDetectionConfig) { config.GetFailedLoginBurst().SetStdDevMultiplier(-1) }},
		{name: "negative_min_count", changeConfig: func(config *modelpb.LoginDetectionConfig) { config.GetScanner().SetMinCount(-1) }},
		{
			name: "profile_missing_window",
			model: func() *modelpb.Model {
				model := newDetectorTestProfile()
				model.GetLoginProfile().GetModelData().SetWindowStats(nil)
				model.GetLoginProfile().GetConfig().SetWindows(nil)
				return model
			}(),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			model := test.model
			if model == nil {
				model = newDetectorTestProfile()
			}
			config := newDetectorTestConfig()
			if test.changeConfig != nil {
				test.changeConfig(config)
			}
			if _, err := NewLoginDetector(model, config); err == nil {
				t.Errorf("NewLoginDetector() error = nil, want error")
			}
		})
	}
	if _, err := NewLoginDetector(newDetectorTestProfile(), nil); err == nil {
		t.Errorf("NewLoginDetector() with nil config error = nil, want error")
	}
}

func TestPoissonWindowLimit(t *testing.T) {
	tests := []struct {
		name               string
		trainingMean       float64
		maxTailProbability float64
		want               int64
	}{
		// Nothing else ever shared the window in training, so any value is unusual.
		{name: "never_counted", trainingMean: 0, maxTailProbability: 1e-6, want: 1},
		// Events were always alone in their window, so only a second one is unusual.
		{name: "always_alone", trainingMean: 1, maxTailProbability: 1e-6, want: 2},
		// One other event on average: P(4 or more others) = 0.019 is the first tail under 0.05.
		{name: "one_other_loose", trainingMean: 2, maxTailProbability: 0.05, want: 5},
		// P(9 or more others) = 1.1e-6 is just above 1e-6; P(10 or more) = 1.0e-7 is below it.
		{name: "one_other_strict", trainingMean: 2, maxTailProbability: 1e-6, want: 11},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := poissonWindowLimit(test.trainingMean, test.maxTailProbability); got != test.want {
				t.Errorf("poissonWindowLimit(%v, %v) = %d, want %d", test.trainingMean, test.maxTailProbability, got, test.want)
			}
		})
	}
	// A stricter probability never lowers the limit.
	previousLimit := int64(0)
	for _, maxTailProbability := range []float64{0.1, 1e-3, 1e-6, 1e-9, 1e-12} {
		limit := poissonWindowLimit(25, maxTailProbability)
		if limit < previousLimit {
			t.Errorf("poissonWindowLimit(25, %v) = %d, below the limit %d for a looser probability", maxTailProbability, limit, previousLimit)
		}
		previousLimit = limit
	}
}

func TestLoginDetectorPoissonThreshold(t *testing.T) {
	config := newDetectorTestConfig()
	// Per-address failures had a training mean of 1 (always alone), so the Poisson limit is 2.
	config.GetFailedLoginsPerAddress().SetMaxPoissonTailProbability(1e-6)
	config.GetFailedLoginsPerAddress().SetMinCount(1)
	detector, err := NewLoginDetector(newDetectorTestProfile(), config)
	if err != nil {
		t.Fatalf("NewLoginDetector() error = %v", err)
	}
	firedCheckNames(t, detector, newDetectorEvent(0, 14, "10.20.0.11", "alice", authFailed))
	gotChecks, _, _ := firedCheckNames(t, detector, newDetectorEvent(1, 14, "10.20.0.11", "alice", authFailed))
	if !containsCheck(gotChecks, modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGINS_PER_ADDRESS) {
		t.Errorf("second failure fired %v, want FAILED_LOGINS_PER_ADDRESS at a Poisson limit of 2", gotChecks)
	}

	config.GetFailedLoginBurst().SetMaxPoissonTailProbability(1)
	if _, err := NewLoginDetector(newDetectorTestProfile(), config); err == nil {
		t.Errorf("NewLoginDetector() with max_poisson_tail_probability 1 error = nil, want error")
	}
}

func newNetworkCheckConfig(weight float64, ipv4PrefixLength int32) *modelpb.LoginNetworkCheckConfig {
	checkConfig := &modelpb.LoginNetworkCheckConfig{}
	checkConfig.SetEnabled(true)
	checkConfig.SetWeight(weight)
	checkConfig.SetIpv4PrefixLength(ipv4PrefixLength)
	return checkConfig
}

func TestLoginDetectorNewClientNetwork(t *testing.T) {
	config := newDetectorTestConfig()
	config.SetNewClientNetwork(newNetworkCheckConfig(1, 16))
	tests := []struct {
		name        string
		event       *genpb.ConnectionEvent
		wantChecks  []modelpb.LoginCheck
		wantFlagged bool
	}{
		{
			// A known user on a new company laptop: new address, but 10.20.0.0/16 is a known network.
			name:       "new_device_on_known_network",
			event:      newDetectorEvent(0, 14, "10.20.6.21", "bob", authorized),
			wantChecks: []modelpb.LoginCheck{modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_ADDRESS},
		},
		{
			// The same user's password used from outside: new address and new network.
			name:  "stolen_password_from_new_network",
			event: newDetectorEvent(0, 14, "192.0.2.45", "bob", authorized),
			wantChecks: []modelpb.LoginCheck{
				modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_ADDRESS,
				modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_NETWORK,
			},
			wantFlagged: true,
		},
		{
			name:  "known_address",
			event: newDetectorEvent(0, 14, "10.20.0.11", "alice", authorized),
		},
		{
			// A local socket has no address to put on a network.
			name:       "unparseable_address",
			event:      newDetectorEvent(0, 14, "[local]", "alice", authorized),
			wantChecks: []modelpb.LoginCheck{modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_ADDRESS},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			detector, err := NewLoginDetector(newDetectorTestProfile(), config)
			if err != nil {
				t.Fatalf("NewLoginDetector() error = %v", err)
			}
			gotChecks, _, gotFlagged := firedCheckNames(t, detector, test.event)
			if !equalChecks(gotChecks, test.wantChecks) || gotFlagged != test.wantFlagged {
				t.Errorf("fired %v, flagged %v, want %v, %v", gotChecks, gotFlagged, test.wantChecks, test.wantFlagged)
			}
		})
	}

	// With /24 networks, the new laptop's 10.20.6.0/24 is new too.
	config.SetNewClientNetwork(newNetworkCheckConfig(1, 24))
	detector, err := NewLoginDetector(newDetectorTestProfile(), config)
	if err != nil {
		t.Fatalf("NewLoginDetector() error = %v", err)
	}
	gotChecks, _, _ := firedCheckNames(t, detector, newDetectorEvent(0, 14, "10.20.6.21", "bob", authorized))
	if !containsCheck(gotChecks, modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_NETWORK) {
		t.Errorf("new laptop with /24 networks fired %v, want NEW_CLIENT_NETWORK", gotChecks)
	}

	config.SetNewClientNetwork(newNetworkCheckConfig(1, 33))
	if _, err := NewLoginDetector(newDetectorTestProfile(), config); err == nil {
		t.Errorf("NewLoginDetector() with a /33 IPv4 network error = nil, want error")
	}
}
