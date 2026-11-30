package main

import (
	"fmt"
	"strings"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/evaluator"
)

// windowCheckTarget is a window check and the attacker types it is meant to catch.
type windowCheckTarget struct {
	check            modelpb.LoginCheck
	attackerProfiles []genpb.AttackerProfile
}

// windowCheckTargets maps each window check's settings name to its target attacks. The other checks
// (new address, new user, odd hour) often flag the same attacks first, so a window check rarely changes
// the overall score; judging it on its own targets shows whether its window length and threshold work.
var windowCheckTargets = map[string]windowCheckTarget{
	"failed_login_burst": {
		check:            modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGIN_BURST,
		attackerProfiles: []genpb.AttackerProfile{genpb.AttackerProfile_ATTACKER_PROFILE_BURST_ATTACKER},
	},
	"failed_logins_per_address": {
		check: modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGINS_PER_ADDRESS,
		attackerProfiles: []genpb.AttackerProfile{
			genpb.AttackerProfile_ATTACKER_PROFILE_BURST_ATTACKER,
			genpb.AttackerProfile_ATTACKER_PROFILE_PASSWORD_SPRAY,
		},
	},
	"distinct_users_per_address": {
		check:            modelpb.LoginCheck_LOGIN_CHECK_DISTINCT_USERS_PER_ADDRESS,
		attackerProfiles: []genpb.AttackerProfile{genpb.AttackerProfile_ATTACKER_PROFILE_PASSWORD_SPRAY},
	},
	"scanner": {
		check:            modelpb.LoginCheck_LOGIN_CHECK_SCANNER,
		attackerProfiles: []genpb.AttackerProfile{genpb.AttackerProfile_ATTACKER_PROFILE_INTERNET_SCANNER},
	},
}

// standaloneCheckResult is how one window check does on its own, averaged over seeds.
type standaloneCheckResult struct {
	// Share of the target attack logins the check fired on.
	targetRecall float64
	// Normal logins the check fired on, per day.
	falseFiresPerDay float64
}

// standaloneCheckResultForSeed scores one check on one seed's grade.
func standaloneCheckResultForSeed(report evaluator.LoginGradeReport, target windowCheckTarget) standaloneCheckResult {
	var targetLogins int64
	for _, profileGrade := range report.AttackerProfiles {
		for _, attackerProfile := range target.attackerProfiles {
			if profileGrade.AttackerProfile == attackerProfile {
				targetLogins += profileGrade.Logins
			}
		}
	}
	var result standaloneCheckResult
	for _, checkGrade := range report.Checks {
		if checkGrade.Check != target.check {
			continue
		}
		var targetFirings int64
		for _, attackerProfile := range target.attackerProfiles {
			targetFirings += checkGrade.FiredOnAttacksByProfile[attackerProfile.String()]
		}
		if targetLogins > 0 {
			result.targetRecall = float64(targetFirings) / float64(targetLogins)
		}
		if days := report.GradedDays(); days > 0 {
			result.falseFiresPerDay = float64(checkGrade.FiredOnNormalLogins) / days
		}
	}
	return result
}

// averageStandaloneCheckResults averages every window check's standalone result over a combination's seeds.
func averageStandaloneCheckResults(reports []evaluator.LoginGradeReport) map[string]standaloneCheckResult {
	averages := make(map[string]standaloneCheckResult)
	if len(reports) == 0 {
		return averages
	}
	for checkSettingsName, target := range windowCheckTargets {
		var total standaloneCheckResult
		for _, report := range reports {
			seedResult := standaloneCheckResultForSeed(report, target)
			total.targetRecall += seedResult.targetRecall
			total.falseFiresPerDay += seedResult.falseFiresPerDay
		}
		averages[checkSettingsName] = standaloneCheckResult{
			targetRecall:     total.targetRecall / float64(len(reports)),
			falseFiresPerDay: total.falseFiresPerDay / float64(len(reports)),
		}
	}
	return averages
}

// writeStandaloneCheckTable adds a table judging a window check on its own targets, for sweeps of that
// check's settings. The best value catches the most target logins without more than maxFalseFiresPerDay
// false fires (no limit when 0); ties go to fewer false fires.
func writeStandaloneCheckTable(report *strings.Builder, sweep settingSweep, summariesByLabel map[string]combinationSummary, maxFalseFiresPerDay float64) {
	checkSettingsName, _, _ := strings.Cut(sweep.settingPath, ".")
	target, isWindowCheck := windowCheckTargets[checkSettingsName]
	if !isWindowCheck {
		return
	}
	var targetNames []string
	for _, attackerProfile := range target.attackerProfiles {
		targetNames = append(targetNames, strings.ReplaceAll(shortProfileName(attackerProfile), "_", " "))
	}

	bestValue := ""
	var best standaloneCheckResult
	for _, value := range sweep.values {
		result := summariesByLabel[sweep.settingPath+"="+value].standaloneCheckResults[checkSettingsName]
		if maxFalseFiresPerDay > 0 && result.falseFiresPerDay > maxFalseFiresPerDay {
			continue
		}
		if bestValue == "" || result.targetRecall > best.targetRecall ||
			(result.targetRecall == best.targetRecall && result.falseFiresPerDay < best.falseFiresPerDay) {
			best, bestValue = result, value
		}
	}

	fmt.Fprintf(report, "\nThe `%s` check on its own, against %s logins:\n\n", checkSettingsName, strings.Join(targetNames, " and "))
	report.WriteString("| Value | Target logins caught | False fires/day |\n|---|---|---|\n")
	for _, value := range sweep.values {
		result := summariesByLabel[sweep.settingPath+"="+value].standaloneCheckResults[checkSettingsName]
		valueLabel := value
		if value == bestValue {
			valueLabel = "**" + value + "** (best on its own)"
		}
		fmt.Fprintf(report, "| %s | %.1f%% | %.1f |\n", valueLabel, 100*result.targetRecall, result.falseFiresPerDay)
	}
}
