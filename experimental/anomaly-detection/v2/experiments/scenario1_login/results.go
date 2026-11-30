package main

import (
	"encoding/csv"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/evaluator"
)

// attackerProfiles are the attacker types reported, in enum order.
var attackerProfiles = []genpb.AttackerProfile{
	genpb.AttackerProfile_ATTACKER_PROFILE_INTERNET_SCANNER,
	genpb.AttackerProfile_ATTACKER_PROFILE_BURST_ATTACKER,
	genpb.AttackerProfile_ATTACKER_PROFILE_PASSWORD_SPRAY,
	genpb.AttackerProfile_ATTACKER_PROFILE_STOLEN_CREDENTIALS,
	genpb.AttackerProfile_ATTACKER_PROFILE_NEW_USER,
	genpb.AttackerProfile_ATTACKER_PROFILE_ODD_HOUR_LOGIN,
}

// seedRun is the grade of one settings combination on one seed.
type seedRun struct {
	seed        int64
	combination settingsCombination
	report      evaluator.LoginGradeReport
}

// combinationSummary averages one settings combination over all seeds.
type combinationSummary struct {
	combination settingsCombination
	average     evaluator.SeedAverage
	fBeta       float64
	// The metric chosen by --rank_by, averaged over seeds, and its population standard deviation across
	// seeds. A difference smaller than the spread may just be seed-to-seed noise.
	rankingScore       float64
	rankingScoreSpread float64
	// Each window check judged on its own target attacks, keyed by its settings name.
	standaloneCheckResults map[string]standaloneCheckResult
}

// Values for --rank_by.
const (
	rankByTypeAverage = "type_average"
	rankByFBeta       = "f_beta"
)

// seedRankingScore is the --rank_by metric for one seed.
func seedRankingScore(report evaluator.LoginGradeReport, rankBy string, beta float64) float64 {
	if rankBy == rankByTypeAverage {
		return report.TypeAverageRecall()
	}
	return fBetaScore(report.Overall.Precision(), report.Overall.Recall(), beta)
}

func rankingMetricName(rankBy string, beta float64) string {
	if rankBy == rankByTypeAverage {
		return "type average"
	}
	if beta == 1 {
		return "F1"
	}
	return fmt.Sprintf("F%g", beta)
}

// fBetaScore weights recall beta times as much as precision; beta 1 is F1.
func fBetaScore(precision, recall, beta float64) float64 {
	betaSquared := beta * beta
	if betaSquared*precision+recall == 0 {
		return 0
	}
	return (1 + betaSquared) * precision * recall / (betaSquared*precision + recall)
}

func summarizeCombinations(combinations []settingsCombination, seedRuns []seedRun, beta float64, rankBy string) []combinationSummary {
	var summaries []combinationSummary
	for _, combination := range combinations {
		var reports []evaluator.LoginGradeReport
		var fBetaTotal float64
		var seedRankingScores []float64
		for _, run := range seedRuns {
			if run.combination.label() != combination.label() {
				continue
			}
			reports = append(reports, run.report)
			fBetaTotal += fBetaScore(run.report.Overall.Precision(), run.report.Overall.Recall(), beta)
			seedRankingScores = append(seedRankingScores, seedRankingScore(run.report, rankBy, beta))
		}
		summary := combinationSummary{combination: combination, average: evaluator.AverageSeedReports(reports)}
		if len(reports) > 0 {
			summary.fBeta = fBetaTotal / float64(len(reports))
			summary.rankingScore, summary.rankingScoreSpread = meanAndPopulationStdDev(seedRankingScores)
			summary.standaloneCheckResults = averageStandaloneCheckResults(reports)
		}
		summaries = append(summaries, summary)
	}
	return summaries
}

func meanAndPopulationStdDev(values []float64) (float64, float64) {
	if len(values) == 0 {
		return 0, 0
	}
	var total float64
	for _, value := range values {
		total += value
	}
	mean := total / float64(len(values))
	var squaredDeviationTotal float64
	for _, value := range values {
		squaredDeviationTotal += (value - mean) * (value - mean)
	}
	return mean, math.Sqrt(squaredDeviationTotal / float64(len(values)))
}

// isEligibleForBest reports whether a combination stays within the false alarm limit. A limit of 0 means none.
func isEligibleForBest(summary combinationSummary, maxFalseAlarmsPerDay float64) bool {
	return maxFalseAlarmsPerDay <= 0 || summary.average.FalseAlarmsPerDay <= maxFalseAlarmsPerDay
}

func shortProfileName(attackerProfile genpb.AttackerProfile) string {
	return strings.ToLower(strings.TrimPrefix(attackerProfile.String(), "ATTACKER_PROFILE_"))
}

func formatRatio(ratio float64) string {
	return strconv.FormatFloat(ratio, 'f', 4, 64)
}

func writeResults(outputDir string, seedRuns []seedRun, summaries []combinationSummary, sweeps []settingSweep, beta float64, seedCount int) error {
	if err := writePerSeedCsv(filepath.Join(outputDir, "per_seed.csv"), seedRuns, beta); err != nil {
		return err
	}
	if err := writeSummaryCsv(filepath.Join(outputDir, "summary.csv"), summaries); err != nil {
		return err
	}
	// Keep the default settings next to their results, so every result can be traced to exact settings.
	defaultSettings, err := os.ReadFile(*detectionConfigPath)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outputDir, "detection_config.textproto"), defaultSettings, 0644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outputDir, "experiment_report.md"), []byte(buildReport(summaries, sweeps, beta, seedCount)), 0644)
}

func writeCsv(path string, rows [][]string) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	csvWriter := csv.NewWriter(file)
	if err := csvWriter.WriteAll(rows); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func writePerSeedCsv(path string, seedRuns []seedRun, beta float64) error {
	header := []string{"seed", "combination", "precision", "recall", "f1", "f_beta", "true_positives", "false_positives", "true_negatives", "false_negatives"}
	for _, attackerProfile := range attackerProfiles {
		header = append(header, shortProfileName(attackerProfile)+"_recall")
	}
	rows := [][]string{header}
	for _, run := range seedRuns {
		overall := run.report.Overall
		row := []string{
			strconv.FormatInt(run.seed, 10), run.combination.label(),
			formatRatio(overall.Precision()), formatRatio(overall.Recall()), formatRatio(overall.F1()),
			formatRatio(fBetaScore(overall.Precision(), overall.Recall(), beta)),
			strconv.FormatInt(overall.TruePositives, 10), strconv.FormatInt(overall.FalsePositives, 10),
			strconv.FormatInt(overall.TrueNegatives, 10), strconv.FormatInt(overall.FalseNegatives, 10),
		}
		recallByProfile := make(map[genpb.AttackerProfile]float64)
		for _, profileGrade := range run.report.AttackerProfiles {
			recallByProfile[profileGrade.AttackerProfile] = profileGrade.Recall()
		}
		for _, attackerProfile := range attackerProfiles {
			row = append(row, formatRatio(recallByProfile[attackerProfile]))
		}
		rows = append(rows, row)
	}
	return writeCsv(path, rows)
}

func writeSummaryCsv(path string, summaries []combinationSummary) error {
	header := []string{"combination", "setting", "value", "precision", "recall", "f1", "f_beta",
		"type_average_recall", "type_average_incident_recall", "false_alarms_per_day", "ranking_score", "ranking_score_seed_spread"}
	for _, attackerProfile := range attackerProfiles {
		profileName := shortProfileName(attackerProfile)
		header = append(header, profileName+"_recall", profileName+"_incident_recall", profileName+"_median_seconds_to_first_alert")
	}
	rows := [][]string{header}
	for _, summary := range summaries {
		row := []string{
			summary.combination.label(), summary.combination.settingPath, summary.combination.value,
			formatRatio(summary.average.Precision), formatRatio(summary.average.Recall), formatRatio(summary.average.F1),
			formatRatio(summary.fBeta), formatRatio(summary.average.TypeAverageRecall), formatRatio(summary.average.TypeAverageIncidentRecall),
			strconv.FormatFloat(summary.average.FalseAlarmsPerDay, 'f', 1, 64),
			formatRatio(summary.rankingScore), formatRatio(summary.rankingScoreSpread),
		}
		for _, attackerProfile := range attackerProfiles {
			alertDelay := ""
			if alertDelaySeconds, wasNoticed := summary.average.MedianAlertDelaySecondsByAttackerProfile[attackerProfile.String()]; wasNoticed {
				alertDelay = strconv.FormatFloat(alertDelaySeconds, 'f', 0, 64)
			}
			row = append(row,
				formatRatio(summary.average.RecallByAttackerProfile[attackerProfile.String()]),
				formatRatio(summary.average.IncidentRecallByAttackerProfile[attackerProfile.String()]),
				alertDelay)
		}
		rows = append(rows, row)
	}
	return writeCsv(path, rows)
}

// buildReport writes one table per sweep, with the defaults as the first row and the best value marked.
func buildReport(summaries []combinationSummary, sweeps []settingSweep, beta float64, seedCount int) string {
	objectiveName := "F1"
	if beta != 1 {
		objectiveName = fmt.Sprintf("F%g", beta)
	}
	rankingName := rankingMetricName(*rankBy, beta)
	var report strings.Builder
	fmt.Fprintf(&report, "# Scenario 1: suspicious login settings sweep\n\n")
	fmt.Fprintf(&report, "Generated %s. Validation weeks only; the test weeks were not scored.\n\n", time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	fmt.Fprintf(&report, "- Data: 14 weeks from 2026-01-05 UTC (10 training, 2 validation, 2 test), seeds %d-%d, generator settings `%s`.\n",
		*firstSeed, *firstSeed+int64(seedCount)-1, *generatorConfigPath)
	fmt.Fprintf(&report, "- Defaults: `%s`. Each sweep changes one setting and keeps the rest at the defaults.\n", *detectionConfigPath)
	fmt.Fprintf(&report, "- Grading is per login. Metrics are averaged over seeds so each seed counts equally. Ranked by %s", rankingName)
	if *maxFalseAlarmsPerDay > 0 {
		fmt.Fprintf(&report, ", among values with at most %g false alarms per day", *maxFalseAlarmsPerDay)
	}
	report.WriteString("; ties go to the value listed first.\n")
	fmt.Fprintf(&report, "- Seed spread: the standard deviation of the %s across seeds. A difference smaller than this may be noise.\n\n", rankingName)

	var defaults combinationSummary
	summariesByLabel := make(map[string]combinationSummary)
	for _, summary := range summaries {
		summariesByLabel[summary.combination.label()] = summary
		if summary.combination.settingPath == "" {
			defaults = summary
		}
	}

	header := fmt.Sprintf("| Value | %s | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day |", objectiveName)
	divider := "|---|---|---|---|---|---|---|---|"
	for _, attackerProfile := range attackerProfiles {
		header += " " + strings.ReplaceAll(shortProfileName(attackerProfile), "_", " ") + " |"
		divider += "---|"
	}
	writeRow := func(valueLabel string, summary combinationSummary) {
		fmt.Fprintf(&report, "| %s | %.3f | %.1f%% | %.1f%% | %.1f%% | %s | %.1f%% | %.1f |", valueLabel, summary.fBeta,
			100*summary.average.Precision, 100*summary.average.Recall, 100*summary.average.TypeAverageRecall,
			formatSpread(summary.rankingScoreSpread, *rankBy), 100*summary.average.TypeAverageIncidentRecall, summary.average.FalseAlarmsPerDay)
		for _, attackerProfile := range attackerProfiles {
			fmt.Fprintf(&report, " %.0f%% |", 100*summary.average.RecallByAttackerProfile[attackerProfile.String()])
		}
		report.WriteString("\n")
	}

	fmt.Fprintf(&report, "## Defaults\n\n%s\n%s\n", header, divider)
	writeRow("defaults", defaults)
	report.WriteString("\n- Type average: the mean of the per-type columns, so a rare attack type counts as much as a common one.\n")
	report.WriteString("- Attacks noticed: the share of attacks with at least one flagged login, averaged over types.\n")
	report.WriteString("- Attacker type columns: the share of that type's logins flagged.\n\n")

	report.WriteString("| Attacker type | Logins caught | Attacks noticed | Median time to first alert |\n|---|---|---|---|\n")
	for _, attackerProfile := range attackerProfiles {
		profileName := attackerProfile.String()
		alertDelay := "never alerted"
		if alertDelaySeconds, wasNoticed := defaults.average.MedianAlertDelaySecondsByAttackerProfile[profileName]; wasNoticed {
			alertDelay = time.Duration(alertDelaySeconds * float64(time.Second)).Round(time.Second).String()
		}
		fmt.Fprintf(&report, "| %s | %.1f%% | %.1f%% | %s |\n", strings.ReplaceAll(shortProfileName(attackerProfile), "_", " "),
			100*defaults.average.RecallByAttackerProfile[profileName], 100*defaults.average.IncidentRecallByAttackerProfile[profileName], alertDelay)
	}

	for _, sweep := range sweeps {
		bestValue := ""
		var best combinationSummary
		for _, value := range sweep.values {
			summary := summariesByLabel[sweep.settingPath+"="+value]
			if !isEligibleForBest(summary, *maxFalseAlarmsPerDay) {
				continue
			}
			if bestValue == "" || summary.rankingScore > best.rankingScore {
				best, bestValue = summary, value
			}
		}
		fmt.Fprintf(&report, "\n## `%s`\n\n%s\n%s\n", sweep.settingPath, header, divider)
		for _, value := range sweep.values {
			valueLabel := value
			if value == bestValue {
				valueLabel = "**" + value + "** (best)"
			} else if !isEligibleForBest(summariesByLabel[sweep.settingPath+"="+value], *maxFalseAlarmsPerDay) {
				valueLabel = value + " (too many false alarms)"
			}
			writeRow(valueLabel, summariesByLabel[sweep.settingPath+"="+value])
		}
		if bestValue == "" {
			fmt.Fprintf(&report, "\nNo value stayed within %g false alarms per day.\n", *maxFalseAlarmsPerDay)
			continue
		}
		fmt.Fprintf(&report, "\nBest: %s = %s, %s %s (%s vs defaults, seed spread %s).\n", sweep.settingPath, bestValue, rankingName,
			formatRankingScore(best.rankingScore, *rankBy), formatRankingChange(best.rankingScore-defaults.rankingScore, *rankBy),
			formatSpread(best.rankingScoreSpread, *rankBy))
		writeStandaloneCheckTable(&report, sweep, summariesByLabel, *maxFalseAlarmsPerDay)
	}
	return report.String()
}

// The type average is a share, shown as a percentage; F-beta is shown as a fraction.
func formatRankingScore(score float64, rankBy string) string {
	if rankBy == rankByTypeAverage {
		return fmt.Sprintf("%.1f%%", 100*score)
	}
	return fmt.Sprintf("%.3f", score)
}

func formatRankingChange(change float64, rankBy string) string {
	if rankBy == rankByTypeAverage {
		return fmt.Sprintf("%+.1f points", 100*change)
	}
	return fmt.Sprintf("%+.3f", change)
}

func formatSpread(spread float64, rankBy string) string {
	if rankBy == rankByTypeAverage {
		return fmt.Sprintf("±%.1f", 100*spread)
	}
	return fmt.Sprintf("±%.3f", spread)
}
