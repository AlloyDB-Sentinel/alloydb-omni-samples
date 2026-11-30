package main

import (
	"math"
	"testing"
	"time"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/evaluator"
)

func TestParseSettingSweep(t *testing.T) {
	sweep, err := parseSettingSweep("odd_hour.weight=1, 2,3")
	if err != nil {
		t.Fatalf("parseSettingSweep() error = %v", err)
	}
	if sweep.settingPath != "odd_hour.weight" || len(sweep.values) != 3 || sweep.values[1] != "2" {
		t.Errorf("parseSettingSweep() = %+v, want odd_hour.weight with values 1, 2, 3", sweep)
	}
	for _, badFlag := range []string{
		"odd_hour.weight",           // no values
		"=1,2",                      // no setting
		"odd_hour.wieght=1",         // typo in the field name
		"odd_hour=1",                // a group of settings, not one setting
		"scanner.min_count=1.5",     // not a whole number
		"new_db_user.enabled=maybe", // not true or false
	} {
		if _, err := parseSettingSweep(badFlag); err == nil {
			t.Errorf("parseSettingSweep(%q) error = nil, want error", badFlag)
		}
	}
}

func TestBuildSettingsCombinationsChangesOneSettingEach(t *testing.T) {
	defaults := &modelpb.LoginDetectionConfig{}
	defaults.SetAlertLine(3)
	oddHour := &modelpb.LoginOddHourCheckConfig{}
	oddHour.SetWeight(1)
	defaults.SetOddHour(oddHour)

	sweeps := []settingSweep{
		{settingPath: "odd_hour.weight", values: []string{"2"}},
		{settingPath: "alert_line", values: []string{"4"}},
		{settingPath: "scanner.enabled", values: []string{"false"}},
	}
	combinations, err := buildSettingsCombinations(defaults, sweeps)
	if err != nil {
		t.Fatalf("buildSettingsCombinations() error = %v", err)
	}
	if len(combinations) != 4 || combinations[0].label() != "defaults" {
		t.Fatalf("got %d combinations starting with %q, want 4 starting with defaults", len(combinations), combinations[0].label())
	}
	oddHourCombination := combinations[1].config
	if oddHourCombination.GetOddHour().GetWeight() != 2 || oddHourCombination.GetAlertLine() != 3 {
		t.Errorf("odd_hour.weight=2 combination has weight %v, alert line %v, want 2, 3",
			oddHourCombination.GetOddHour().GetWeight(), oddHourCombination.GetAlertLine())
	}
	if combinations[2].config.GetAlertLine() != 4 || combinations[2].config.GetOddHour().GetWeight() != 1 {
		t.Errorf("alert_line=4 combination changed more than the alert line")
	}
	if combinations[3].config.GetScanner().GetEnabled() {
		t.Errorf("scanner.enabled=false combination has the scanner enabled")
	}
	// The defaults are never modified by a sweep.
	if defaults.GetOddHour().GetWeight() != 1 || defaults.GetAlertLine() != 3 {
		t.Errorf("defaults changed to weight %v, alert line %v", defaults.GetOddHour().GetWeight(), defaults.GetAlertLine())
	}
}

func TestFBetaScore(t *testing.T) {
	tests := []struct {
		precision, recall, beta, want float64
	}{
		{precision: 0.5, recall: 0.5, beta: 1, want: 0.5},
		{precision: 1, recall: 0.5, beta: 1, want: 2.0 / 3},
		// F2 leans toward recall, so low recall pulls it down more than F1.
		{precision: 1, recall: 0.5, beta: 2, want: 5 * 0.5 / (4 + 0.5)},
		{precision: 0, recall: 0, beta: 1, want: 0},
	}
	for _, test := range tests {
		if got := fBetaScore(test.precision, test.recall, test.beta); math.Abs(got-test.want) > 1e-9 {
			t.Errorf("fBetaScore(%v, %v, %v) = %v, want %v", test.precision, test.recall, test.beta, got, test.want)
		}
	}
}

func TestMeanAndPopulationStdDev(t *testing.T) {
	mean, spread := meanAndPopulationStdDev([]float64{0.7, 0.8, 0.9})
	if math.Abs(mean-0.8) > 1e-9 || math.Abs(spread-math.Sqrt(0.02/3)) > 1e-9 {
		t.Errorf("meanAndPopulationStdDev() = %v, %v, want 0.8, %v", mean, spread, math.Sqrt(0.02/3))
	}
	if mean, spread := meanAndPopulationStdDev(nil); mean != 0 || spread != 0 {
		t.Errorf("meanAndPopulationStdDev(nil) = %v, %v, want 0, 0", mean, spread)
	}
}

func TestSetDetectionSettingWindowLength(t *testing.T) {
	config := &modelpb.LoginDetectionConfig{}
	if err := setDetectionSetting(config, "failed_login_burst.window", "1h"); err != nil {
		t.Fatalf("setDetectionSetting() error = %v", err)
	}
	if got := config.GetFailedLoginBurst().GetWindow().AsDuration(); got != time.Hour {
		t.Errorf("window = %v, want 1h", got)
	}
	for _, badValue := range []string{"60", "-5m", "0s"} {
		if err := setDetectionSetting(config, "failed_login_burst.window", badValue); err == nil {
			t.Errorf("setDetectionSetting(window=%q) error = nil, want error", badValue)
		}
	}
}

func TestStandaloneCheckResultForSeed(t *testing.T) {
	burst := genpb.AttackerProfile_ATTACKER_PROFILE_BURST_ATTACKER
	spray := genpb.AttackerProfile_ATTACKER_PROFILE_PASSWORD_SPRAY
	report := evaluator.LoginGradeReport{
		AttackerProfiles: []evaluator.AttackerProfileGrade{{AttackerProfile: burst, Logins: 80}, {AttackerProfile: spray, Logins: 20}},
		Checks: []evaluator.CheckGrade{{
			Check:                   modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGINS_PER_ADDRESS,
			FiredOnNormalLogins:     4,
			FiredOnAttacksByProfile: map[string]int64{burst.String(): 70, spray.String(): 5},
		}},
		FirstTimestampMs: 0,
		LastTimestampMs:  2 * 24 * int64(time.Hour/time.Millisecond),
	}
	// Failures from one IP targets bursts and sprays: 75 of 100 target logins, 4 false fires over 2 days.
	result := standaloneCheckResultForSeed(report, windowCheckTargets["failed_logins_per_address"])
	if math.Abs(result.targetRecall-0.75) > 1e-9 || math.Abs(result.falseFiresPerDay-2) > 1e-9 {
		t.Errorf("standaloneCheckResultForSeed() = %+v, want target recall 0.75, 2 false fires/day", result)
	}
}

func TestSetDetectionSettingWholeNumber(t *testing.T) {
	config := &modelpb.LoginDetectionConfig{}
	if err := setDetectionSetting(config, "new_client_network.ipv4_prefix_length", "24"); err != nil {
		t.Fatalf("setDetectionSetting() error = %v", err)
	}
	if got := config.GetNewClientNetwork().GetIpv4PrefixLength(); got != 24 {
		t.Errorf("ipv4_prefix_length = %d, want 24", got)
	}
	if err := setDetectionSetting(config, "new_client_network.ipv4_prefix_length", "16.5"); err == nil {
		t.Errorf("setDetectionSetting(16.5) error = nil, want error")
	}
}
