package service

import (
	"fmt"
	"math"
	"time"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	findingpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

const hoursPerDay = 24

// LoginDetector scores connection events against a login profile. Each enabled check that fires adds its
// weight to the event's score, and an event whose score reaches the alert line is flagged.
// It never reads the ground truth label on an event.
type LoginDetector struct {
	config        *modelpb.LoginDetectionConfig
	ignoreRules   *common.LoginIgnoreRules
	windowTracker *common.LoginWindowTracker

	seenClientAddresses map[string]bool
	seenDbUsers         map[string]bool

	// Smoothed share of training logins in each UTC hour of day: (logins in hour + 1) / (all logins + 24).
	loginShareByHourOfDay [hoursPerDay]float64

	windowChecks []loginWindowCheck
}

// loginWindowCheck is one enabled window check with its threshold worked out from the profile.
type loginWindowCheck struct {
	check       modelpb.LoginCheck
	weight      float64
	signal      modelpb.LoginWindowSignal
	windowIndex int
	window      time.Duration
	// The check fires when the window's value reaches this count.
	threshold int64
}

// NewLoginDetector validates the config against the profile and builds the detector. The profile's
// training config supplies the ignore rules and windows, so detection skips and counts exactly what
// training did.
func NewLoginDetector(model *modelpb.Model, config *modelpb.LoginDetectionConfig) (*LoginDetector, error) {
	if !model.HasLoginProfile() {
		return nil, fmt.Errorf("%w: invalid model scenario: expected LoginProfile, got %v", common.ErrInvalidArgument, model.WhichScenario())
	}
	if err := ValidateLoginDetectionConfig(config); err != nil {
		return nil, err
	}
	profile := model.GetLoginProfile().GetModelData()
	trainingConfig := model.GetLoginProfile().GetConfig()

	ignoreRules, err := common.NewLoginIgnoreRules(trainingConfig.GetIgnoredDbUsers(), trainingConfig.GetIgnoredClientCidrs())
	if err != nil {
		return nil, err
	}
	windowTracker, err := common.NewLoginWindowTracker(trainingConfig.GetWindows())
	if err != nil {
		return nil, err
	}
	detector := &LoginDetector{
		config:              config,
		ignoreRules:         ignoreRules,
		windowTracker:       windowTracker,
		seenClientAddresses: make(map[string]bool),
		seenDbUsers:         make(map[string]bool),
	}
	for _, seenAddress := range profile.GetSeenClientAddresses() {
		detector.seenClientAddresses[seenAddress.GetClientAddress()] = true
	}
	for _, seenUser := range profile.GetSeenDbUsers() {
		detector.seenDbUsers[seenUser.GetDbUser()] = true
	}

	loginsByHourOfDay := profile.GetSuccessfulLoginsByHourOfDay()
	if len(loginsByHourOfDay) != 0 && len(loginsByHourOfDay) != hoursPerDay {
		return nil, fmt.Errorf("%w: profile has %d hour-of-day counts, want %d", common.ErrInvalidArgument, len(loginsByHourOfDay), hoursPerDay)
	}
	var totalLogins int64
	for _, logins := range loginsByHourOfDay {
		totalLogins += logins
	}
	for hour := range detector.loginShareByHourOfDay {
		var loginsInHour int64
		if len(loginsByHourOfDay) == hoursPerDay {
			loginsInHour = loginsByHourOfDay[hour]
		}
		detector.loginShareByHourOfDay[hour] = float64(loginsInHour+1) / float64(totalLogins+hoursPerDay)
	}

	windowCheckSettings := []struct {
		check  modelpb.LoginCheck
		signal modelpb.LoginWindowSignal
		config *modelpb.LoginWindowCheckConfig
	}{
		{modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGIN_BURST, modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS, config.GetFailedLoginBurst()},
		{modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGINS_PER_ADDRESS, modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS_PER_ADDRESS, config.GetFailedLoginsPerAddress()},
		{modelpb.LoginCheck_LOGIN_CHECK_DISTINCT_USERS_PER_ADDRESS, modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DISTINCT_USERS_PER_ADDRESS, config.GetDistinctUsersPerAddress()},
		{modelpb.LoginCheck_LOGIN_CHECK_SCANNER, modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DROPPED_CONNECTIONS_PER_ADDRESS, config.GetScanner()},
	}
	for _, setting := range windowCheckSettings {
		if !setting.config.GetEnabled() {
			continue
		}
		windowIndex, err := findProfileWindow(profile.GetWindowStats(), setting.signal, setting.config)
		if err != nil {
			return nil, fmt.Errorf("%v: %w", setting.check, err)
		}
		windowStats := profile.GetWindowStats()[windowIndex]
		var threshold int64
		if setting.check == modelpb.LoginCheck_LOGIN_CHECK_SCANNER {
			threshold = setting.config.GetMinCount()
		} else {
			trainingLimit := windowStats.GetMean() + setting.config.GetStdDevMultiplier()*windowStats.GetStdDev()
			threshold = max(setting.config.GetMinCount(), int64(math.Ceil(trainingLimit)))
		}
		detector.windowChecks = append(detector.windowChecks, loginWindowCheck{
			check:       setting.check,
			weight:      setting.config.GetWeight(),
			signal:      setting.signal,
			windowIndex: windowIndex,
			window:      windowStats.GetWindow().GetWindow().AsDuration(),
			// A threshold of 0 would fire on every event, including ones the window never counted.
			threshold: max(threshold, 1),
		})
	}
	return detector, nil
}

// ValidateLoginDetectionConfig ensures the alert line is positive and every check's settings are usable.
func ValidateLoginDetectionConfig(config *modelpb.LoginDetectionConfig) error {
	if config == nil {
		return fmt.Errorf("%w: detection config is required", common.ErrInvalidArgument)
	}
	if config.GetAlertLine() <= 0 {
		return fmt.Errorf("%w: alert_line must be positive, got %v", common.ErrInvalidArgument, config.GetAlertLine())
	}
	weightsByCheck := map[string]float64{
		"new_client_address":         config.GetNewClientAddress().GetWeight(),
		"new_db_user":                config.GetNewDbUser().GetWeight(),
		"odd_hour":                   config.GetOddHour().GetWeight(),
		"failed_login_burst":         config.GetFailedLoginBurst().GetWeight(),
		"failed_logins_per_address":  config.GetFailedLoginsPerAddress().GetWeight(),
		"distinct_users_per_address": config.GetDistinctUsersPerAddress().GetWeight(),
		"scanner":                    config.GetScanner().GetWeight(),
	}
	for checkName, weight := range weightsByCheck {
		if weight < 0 || math.IsNaN(weight) {
			return fmt.Errorf("%w: %s.weight must not be negative, got %v", common.ErrInvalidArgument, checkName, weight)
		}
	}
	if config.GetOddHour().GetEnabled() {
		maxHourShare := config.GetOddHour().GetMaxHourShare()
		if !(maxHourShare > 0 && maxHourShare <= 1) {
			return fmt.Errorf("%w: odd_hour.max_hour_share must be in (0, 1], got %v", common.ErrInvalidArgument, maxHourShare)
		}
	}
	windowChecks := map[string]*modelpb.LoginWindowCheckConfig{
		"failed_login_burst":         config.GetFailedLoginBurst(),
		"failed_logins_per_address":  config.GetFailedLoginsPerAddress(),
		"distinct_users_per_address": config.GetDistinctUsersPerAddress(),
		"scanner":                    config.GetScanner(),
	}
	for checkName, windowCheck := range windowChecks {
		if windowCheck.GetStdDevMultiplier() < 0 || math.IsNaN(windowCheck.GetStdDevMultiplier()) {
			return fmt.Errorf("%w: %s.std_dev_multiplier must not be negative", common.ErrInvalidArgument, checkName)
		}
		if windowCheck.GetMinCount() < 0 {
			return fmt.Errorf("%w: %s.min_count must not be negative", common.ErrInvalidArgument, checkName)
		}
		if windowCheck.HasWindow() && windowCheck.GetWindow().CheckValid() != nil {
			return fmt.Errorf("%w: %s.window must be a valid duration", common.ErrInvalidArgument, checkName)
		}
	}
	return nil
}

// findProfileWindow returns the index of the profile window a check reads: the one with the check's
// window length when set, otherwise the first window with the check's signal.
func findProfileWindow(windowStats []*modelpb.LoginWindowStats, signal modelpb.LoginWindowSignal, checkConfig *modelpb.LoginWindowCheckConfig) (int, error) {
	for windowIndex, stats := range windowStats {
		if stats.GetWindow().GetSignal() != signal {
			continue
		}
		if !checkConfig.HasWindow() || stats.GetWindow().GetWindow().AsDuration() == checkConfig.GetWindow().AsDuration() {
			return windowIndex, nil
		}
	}
	if checkConfig.HasWindow() {
		return 0, fmt.Errorf("%w: profile has no %v window of %v; add it to the training config and rebuild the profile",
			common.ErrInvalidArgument, signal, checkConfig.GetWindow().AsDuration())
	}
	return 0, fmt.Errorf("%w: profile has no %v window; add one to the training config and rebuild the profile", common.ErrInvalidArgument, signal)
}

// WarmUp counts an event in the sliding windows without scoring it. Feed it the end of the training
// data before detection, so windows that span the start of detection are not empty.
func (d *LoginDetector) WarmUp(event *genpb.ConnectionEvent) error {
	if d.ignoreRules.IsIgnored(event) {
		return nil
	}
	_, err := d.windowTracker.Observe(event)
	return err
}

// Judge scores one event and returns its finding. Events must arrive in time order, because the
// sliding windows depend on it. Judge does not support concurrent calls.
func (d *LoginDetector) Judge(event *genpb.ConnectionEvent) (*findingpb.LoginFinding, error) {
	finding := &findingpb.LoginFinding{}
	finding.SetEvent(event)
	if d.ignoreRules.IsIgnored(event) {
		finding.SetIsIgnored(true)
		return finding, nil
	}
	windowValues, err := d.windowTracker.ObserveAndGetAllValues(event)
	if err != nil {
		return nil, err
	}

	var firedChecks []*findingpb.LoginCheckResult
	recordFiredCheck := func(check modelpb.LoginCheck, weight float64, reason string) {
		result := &findingpb.LoginCheckResult{}
		result.SetCheck(check)
		result.SetWeight(weight)
		result.SetReason(reason)
		firedChecks = append(firedChecks, result)
	}

	clientAddress := event.GetClientAddress()
	if d.config.GetNewClientAddress().GetEnabled() && !d.seenClientAddresses[clientAddress] {
		recordFiredCheck(modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_ADDRESS, d.config.GetNewClientAddress().GetWeight(),
			fmt.Sprintf("client address %s never logged in successfully during training", clientAddress))
	}
	dbUser := event.GetDbUser()
	if d.config.GetNewDbUser().GetEnabled() && dbUser != "" && !d.seenDbUsers[dbUser] {
		recordFiredCheck(modelpb.LoginCheck_LOGIN_CHECK_NEW_DB_USER, d.config.GetNewDbUser().GetWeight(),
			fmt.Sprintf("user %s never logged in successfully during training", dbUser))
	}
	if d.config.GetOddHour().GetEnabled() {
		hourOfDay := time.UnixMilli(event.GetTimestampMs()).UTC().Hour()
		hourShare := d.loginShareByHourOfDay[hourOfDay]
		if hourShare < d.config.GetOddHour().GetMaxHourShare() {
			recordFiredCheck(modelpb.LoginCheck_LOGIN_CHECK_ODD_HOUR, d.config.GetOddHour().GetWeight(),
				fmt.Sprintf("the %02d:00 UTC hour had %.2f%% of training logins, below %.2f%%",
					hourOfDay, 100*hourShare, 100*d.config.GetOddHour().GetMaxHourShare()))
		}
	}
	for _, windowCheck := range d.windowChecks {
		windowValue := windowValues[windowCheck.windowIndex]
		if windowValue < windowCheck.threshold {
			continue
		}
		// A database-wide burst is blamed only on the failures in it, not on other users logging in meanwhile.
		if windowCheck.check == modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGIN_BURST &&
			event.GetOutcome() != genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTH_FAILED {
			continue
		}
		if windowCheck.check == modelpb.LoginCheck_LOGIN_CHECK_SCANNER &&
			(event.GetOutcome() != genpb.ConnectionOutcome_CONNECTION_OUTCOME_DROPPED_BEFORE_AUTH || d.seenClientAddresses[clientAddress]) {
			continue
		}
		recordFiredCheck(windowCheck.check, windowCheck.weight,
			fmt.Sprintf("%d %s in the last %v, threshold %d", windowValue, describeWindowSignal(windowCheck.signal, clientAddress), windowCheck.window, windowCheck.threshold))
	}

	var score float64
	for _, firedCheck := range firedChecks {
		score += firedCheck.GetWeight()
	}
	finding.SetScore(score)
	finding.SetIsFlagged(score >= d.config.GetAlertLine())
	finding.SetFiredChecks(firedChecks)
	return finding, nil
}

// describeWindowSignal names what a window counted, for a finding's reason.
func describeWindowSignal(signal modelpb.LoginWindowSignal, clientAddress string) string {
	switch signal {
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS:
		return "failed logins across the database"
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS_PER_ADDRESS:
		return "failed logins from " + clientAddress
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DISTINCT_USERS_PER_ADDRESS:
		return "different users tried from " + clientAddress
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DROPPED_CONNECTIONS_PER_ADDRESS:
		return "connections dropped before login from " + clientAddress
	default:
		return signal.String()
	}
}
