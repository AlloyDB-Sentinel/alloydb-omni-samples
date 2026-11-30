// Command login_grading grades login detection findings against the ground truth labels on their events
// and prints precision, recall and F1, overall, per attacker type and per check. Pass one findings file per
// seed; with several, it also averages the seeds so each counts equally.
//
// Usage:
//
//	go run ./v2/evaluator/tools/login_grading \
//	  --json_output=output/seeds/validation_grade.json \
//	  output/seeds/seed_*/validation_findings.binproto
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"google.golang.org/protobuf/encoding/protodelim"

	findingpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/evaluator"
)

var (
	incidentGap        = flag.Duration("incident_gap", 30*time.Minute, "An attacker's logins belong to one incident while each comes within this long of the previous one.")
	jsonOutputPath     = flag.String("json_output", "", "Optional path to also write every seed's report and the average as JSON, for the experiment program.")
	falseAlarmRowLimit = flag.Int("false_alarm_rows", 10, "How many of the users and addresses with the most false alarms to print.")
)

// gradeOutput is what --json_output writes.
type gradeOutput struct {
	FindingsPaths []string                     `json:"findings_paths"`
	SeedReports   []evaluator.LoginGradeReport `json:"seed_reports"`
	Average       evaluator.SeedAverage        `json:"average"`
}

func main() {
	flag.Parse()
	findingsPaths := flag.Args()
	if len(findingsPaths) == 0 {
		log.Fatalf("pass at least one findings file, e.g. output/seeds/seed_42/validation_findings.binproto")
	}

	var seedReports []evaluator.LoginGradeReport
	for _, findingsPath := range findingsPaths {
		report, err := gradeFindingsFile(findingsPath, *incidentGap)
		if err != nil {
			log.Fatalf("Failed to grade %q: %v", findingsPath, err)
		}
		seedReports = append(seedReports, report)
	}
	average := evaluator.AverageSeedReports(seedReports)
	if err := printReport(os.Stdout, findingsPaths, seedReports, average, *falseAlarmRowLimit); err != nil {
		log.Fatalf("Failed to print report: %v", err)
	}

	if *jsonOutputPath != "" {
		jsonData, err := json.MarshalIndent(gradeOutput{FindingsPaths: findingsPaths, SeedReports: seedReports, Average: average}, "", "  ")
		if err != nil {
			log.Fatalf("Failed to encode JSON: %v", err)
		}
		if err := os.WriteFile(*jsonOutputPath, jsonData, 0644); err != nil {
			log.Fatalf("Failed to write JSON: %v", err)
		}
	}
}

func gradeFindingsFile(path string, incidentGap time.Duration) (evaluator.LoginGradeReport, error) {
	file, err := os.Open(path)
	if err != nil {
		return evaluator.LoginGradeReport{}, err
	}
	defer file.Close()
	return gradeFindings(bufio.NewReader(file), incidentGap)
}

// gradeFindings grades every length-delimited LoginFinding in the reader.
func gradeFindings(reader *bufio.Reader, incidentGap time.Duration) (evaluator.LoginGradeReport, error) {
	grader, err := evaluator.NewLoginGrader(incidentGap)
	if err != nil {
		return evaluator.LoginGradeReport{}, err
	}
	for findingCount := 0; ; findingCount++ {
		finding := &findingpb.LoginFinding{}
		err := protodelim.UnmarshalFrom(reader, finding)
		if errors.Is(err, io.EOF) {
			return grader.Report(), nil
		}
		if err != nil {
			return evaluator.LoginGradeReport{}, fmt.Errorf("failed to read finding %d: %w", findingCount, err)
		}
		if err := grader.Add(finding); err != nil {
			return evaluator.LoginGradeReport{}, fmt.Errorf("finding %d: %w", findingCount, err)
		}
	}
}

// printReport writes a readable grade: one line per seed, then the seed average per attacker type, then per
// check and false alarm counts summed over all seeds.
func printReport(output io.Writer, findingsPaths []string, seedReports []evaluator.LoginGradeReport, average evaluator.SeedAverage, falseAlarmRowLimit int) error {
	table := tabwriter.NewWriter(output, 0, 0, 2, ' ', 0)

	fmt.Fprintln(table, "Per seed\tprecision\trecall\tF1\tcaught\tmissed\tfalse alarms")
	for i, report := range seedReports {
		fmt.Fprintf(table, "%s\t%s\t%s\t%.3f\t%d\t%d\t%d\n", findingsPaths[i], percent(report.Overall.Precision()), percent(report.Overall.Recall()),
			report.Overall.F1(), report.Overall.TruePositives, report.Overall.FalseNegatives, report.Overall.FalsePositives)
	}
	fmt.Fprintf(table, "\nAverage of %d seeds\tprecision %s\trecall %s\tF1 %.3f\tfalse alarm rate %s\n",
		average.SeedCount, percent(average.Precision), percent(average.Recall), average.F1, percent(average.FalseAlarmRate))
	fmt.Fprintf(table, "Each attacker type counted equally\tlogins caught %s\tincidents noticed %s\tfalse alarms/day %.1f\n\n",
		percent(average.TypeAverageRecall), percent(average.TypeAverageIncidentRecall), average.FalseAlarmsPerDay)

	fmt.Fprintln(table, "Attacker type\tlogins caught\tincidents noticed\tmedian time to first alert")
	var profileNames []string
	for profileName := range average.RecallByAttackerProfile {
		profileNames = append(profileNames, profileName)
	}
	sort.Strings(profileNames)
	for _, profileName := range profileNames {
		alertDelay := "never alerted"
		if alertDelaySeconds, wasNoticed := average.MedianAlertDelaySecondsByAttackerProfile[profileName]; wasNoticed {
			alertDelay = (time.Duration(alertDelaySeconds * float64(time.Second))).Round(time.Second).String()
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", strings.TrimPrefix(profileName, "ATTACKER_PROFILE_"),
			percent(average.RecallByAttackerProfile[profileName]), percent(average.IncidentRecallByAttackerProfile[profileName]), alertDelay)
	}

	checkTotals := make(map[string]*evaluator.CheckGrade)
	falseAlarmTotals := make(map[string]*evaluator.FalseAlarmSource)
	for _, report := range seedReports {
		for _, checkGrade := range report.Checks {
			checkName := checkGrade.Check.String()
			if checkTotals[checkName] == nil {
				checkTotals[checkName] = &evaluator.CheckGrade{Check: checkGrade.Check}
			}
			checkTotals[checkName].FiredOnAttacks += checkGrade.FiredOnAttacks
			checkTotals[checkName].FiredOnNormalLogins += checkGrade.FiredOnNormalLogins
		}
		for _, source := range report.FalseAlarmSources {
			sourceKey := source.DbUser + "@" + source.ClientAddress
			if falseAlarmTotals[sourceKey] == nil {
				falseAlarmTotals[sourceKey] = &evaluator.FalseAlarmSource{DbUser: source.DbUser, ClientAddress: source.ClientAddress}
			}
			falseAlarmTotals[sourceKey].FlaggedLogins += source.FlaggedLogins
		}
	}

	fmt.Fprintln(table, "\nCheck (all seeds)\tfired on attacks\tfired on normal\tshare on attacks")
	var checkGrades []*evaluator.CheckGrade
	for _, checkGrade := range checkTotals {
		checkGrades = append(checkGrades, checkGrade)
	}
	sort.Slice(checkGrades, func(i, j int) bool { return checkGrades[i].Check < checkGrades[j].Check })
	for _, checkGrade := range checkGrades {
		fmt.Fprintf(table, "%s\t%d\t%d\t%s\n", strings.TrimPrefix(checkGrade.Check.String(), "LOGIN_CHECK_"),
			checkGrade.FiredOnAttacks, checkGrade.FiredOnNormalLogins, percent(checkGrade.Precision()))
	}

	fmt.Fprintln(table, "\nMost false alarms (all seeds)\taddress\tflagged logins")
	var falseAlarmSources []*evaluator.FalseAlarmSource
	for _, source := range falseAlarmTotals {
		falseAlarmSources = append(falseAlarmSources, source)
	}
	sort.Slice(falseAlarmSources, func(i, j int) bool {
		if falseAlarmSources[i].FlaggedLogins != falseAlarmSources[j].FlaggedLogins {
			return falseAlarmSources[i].FlaggedLogins > falseAlarmSources[j].FlaggedLogins
		}
		return falseAlarmSources[i].DbUser+falseAlarmSources[i].ClientAddress < falseAlarmSources[j].DbUser+falseAlarmSources[j].ClientAddress
	})
	if len(falseAlarmSources) == 0 {
		fmt.Fprintln(table, "(none)")
	}
	for i, source := range falseAlarmSources {
		if i == falseAlarmRowLimit {
			fmt.Fprintf(table, "... %d more\n", len(falseAlarmSources)-falseAlarmRowLimit)
			break
		}
		fmt.Fprintf(table, "%s\t%s\t%d\n", source.DbUser, source.ClientAddress, source.FlaggedLogins)
	}
	return table.Flush()
}

func percent(ratio float64) string {
	return fmt.Sprintf("%.1f%%", 100*ratio)
}
