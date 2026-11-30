// Package evaluator grades detection findings against the generator's ground truth labels.
package evaluator

import (
	"fmt"
	"sort"
	"time"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	findingpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

// ConfusionCounts counts logins by whether they were flagged and whether they were really attacks.
type ConfusionCounts struct {
	// Attacks that were flagged.
	TruePositives int64 `json:"true_positives"`
	// Normal logins that were flagged.
	FalsePositives int64 `json:"false_positives"`
	// Normal logins that were not flagged.
	TrueNegatives int64 `json:"true_negatives"`
	// Attacks that were not flagged.
	FalseNegatives int64 `json:"false_negatives"`
}

// Precision is the share of flagged logins that were attacks: TP / (TP + FP). It is 0 when nothing was flagged.
func (c ConfusionCounts) Precision() float64 {
	return safeRatio(c.TruePositives, c.TruePositives+c.FalsePositives)
}

// Recall is the share of attack logins that were flagged: TP / (TP + FN). It is 0 when there were no attacks.
func (c ConfusionCounts) Recall() float64 {
	return safeRatio(c.TruePositives, c.TruePositives+c.FalseNegatives)
}

// F1 balances precision and recall: 2 * precision * recall / (precision + recall).
func (c ConfusionCounts) F1() float64 {
	precision, recall := c.Precision(), c.Recall()
	if precision+recall == 0 {
		return 0
	}
	return 2 * precision * recall / (precision + recall)
}

// FalseAlarmRate is the share of normal logins that were flagged: FP / (FP + TN).
func (c ConfusionCounts) FalseAlarmRate() float64 {
	return safeRatio(c.FalsePositives, c.FalsePositives+c.TrueNegatives)
}

func (c *ConfusionCounts) add(other ConfusionCounts) {
	c.TruePositives += other.TruePositives
	c.FalsePositives += other.FalsePositives
	c.TrueNegatives += other.TrueNegatives
	c.FalseNegatives += other.FalseNegatives
}

func safeRatio(numerator, denominator int64) float64 {
	if denominator == 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

// AttackerProfileGrade is how well one attacker type was caught.
type AttackerProfileGrade struct {
	AttackerProfile genpb.AttackerProfile `json:"attacker_profile"`
	Logins          int64                 `json:"logins"`
	FlaggedLogins   int64                 `json:"flagged_logins"`
	// Runs of this attacker's logins with no gap longer than the incident gap.
	Incidents int64 `json:"incidents"`
	// Incidents with at least one flagged login, i.e. an operator would have noticed.
	NoticedIncidents int64 `json:"noticed_incidents"`
	// For each noticed incident, time from its first login to its first flagged login.
	AlertDelaysMs []int64 `json:"alert_delays_ms"`
}

// Recall is the share of this attacker's logins that were flagged.
func (g AttackerProfileGrade) Recall() float64 {
	return safeRatio(g.FlaggedLogins, g.Logins)
}

// IncidentRecall is the share of this attacker's incidents that were noticed at all.
func (g AttackerProfileGrade) IncidentRecall() float64 {
	return safeRatio(g.NoticedIncidents, g.Incidents)
}

// MedianAlertDelay is the middle time from an incident's first login to its first alert, over noticed
// incidents. It is 0 when no incident was noticed.
func (g AttackerProfileGrade) MedianAlertDelay() time.Duration {
	if len(g.AlertDelaysMs) == 0 {
		return 0
	}
	sortedDelaysMs := append([]int64(nil), g.AlertDelaysMs...)
	sort.Slice(sortedDelaysMs, func(i, j int) bool { return sortedDelaysMs[i] < sortedDelaysMs[j] })
	middle := len(sortedDelaysMs) / 2
	if len(sortedDelaysMs)%2 == 1 {
		return time.Duration(sortedDelaysMs[middle]) * time.Millisecond
	}
	return time.Duration((sortedDelaysMs[middle-1]+sortedDelaysMs[middle])/2) * time.Millisecond
}

// CheckGrade is how often one check fired on attacks and on normal logins.
type CheckGrade struct {
	Check               modelpb.LoginCheck `json:"check"`
	FiredOnAttacks      int64              `json:"fired_on_attacks"`
	FiredOnNormalLogins int64              `json:"fired_on_normal_logins"`
	// Firings on attacks, by attacker type name, so a check can be judged on the attacks it targets.
	FiredOnAttacksByProfile map[string]int64 `json:"fired_on_attacks_by_profile"`
}

// Precision is the share of this check's firings that were on attacks.
func (g CheckGrade) Precision() float64 {
	return safeRatio(g.FiredOnAttacks, g.FiredOnAttacks+g.FiredOnNormalLogins)
}

// FalseAlarmSource counts flagged normal logins from one user and address, to show who the false alarms hit.
type FalseAlarmSource struct {
	DbUser        string `json:"db_user"`
	ClientAddress string `json:"client_address"`
	FlaggedLogins int64  `json:"flagged_logins"`
}

// LoginGradeReport is the grade of one findings file.
type LoginGradeReport struct {
	Overall ConfusionCounts `json:"overall"`
	// Normal logins skipped by the ignore rules, e.g. the health agent. They are left out of Overall so they
	// do not inflate true negatives. Ignored attacks are never left out; they count as missed.
	IgnoredNormalLogins int64                  `json:"ignored_normal_logins"`
	AttackerProfiles    []AttackerProfileGrade `json:"attacker_profiles"`
	Checks              []CheckGrade           `json:"checks"`
	// Sorted from most to fewest flagged logins.
	FalseAlarmSources []FalseAlarmSource `json:"false_alarm_sources"`
	// Time span of the graded findings, used for per-day rates.
	FirstTimestampMs int64 `json:"first_timestamp_ms"`
	LastTimestampMs  int64 `json:"last_timestamp_ms"`
}

// GradedDays is the length of the graded period in days.
func (r LoginGradeReport) GradedDays() float64 {
	return float64(r.LastTimestampMs-r.FirstTimestampMs) / float64(24*time.Hour/time.Millisecond)
}

// FalseAlarmsPerDay is the number of flagged normal logins per day of graded data.
func (r LoginGradeReport) FalseAlarmsPerDay() float64 {
	days := r.GradedDays()
	if days <= 0 {
		return 0
	}
	return float64(r.Overall.FalsePositives) / days
}

// TypeAverageRecall is the mean of each attacker type's login recall, so every type counts equally however
// many logins it has. It is 0 when there were no attacks.
func (r LoginGradeReport) TypeAverageRecall() float64 {
	if len(r.AttackerProfiles) == 0 {
		return 0
	}
	var recallTotal float64
	for _, profileGrade := range r.AttackerProfiles {
		recallTotal += profileGrade.Recall()
	}
	return recallTotal / float64(len(r.AttackerProfiles))
}

// TypeAverageIncidentRecall is the mean of each attacker type's incident recall.
func (r LoginGradeReport) TypeAverageIncidentRecall() float64 {
	if len(r.AttackerProfiles) == 0 {
		return 0
	}
	var recallTotal float64
	for _, profileGrade := range r.AttackerProfiles {
		recallTotal += profileGrade.IncidentRecall()
	}
	return recallTotal / float64(len(r.AttackerProfiles))
}

// LoginGrader compares each finding's flag with the label on its event. Findings must arrive in time order,
// so attack logins can be grouped into incidents.
type LoginGrader struct {
	incidentGapMs int64

	overall             ConfusionCounts
	ignoredNormalLogins int64
	profileGrades       map[genpb.AttackerProfile]*AttackerProfileGrade
	openIncidents       map[genpb.AttackerProfile]*openIncident
	checkGrades         map[modelpb.LoginCheck]*CheckGrade
	falseAlarmCounts    map[falseAlarmKey]int64
	firstTimestampMs    int64
	lastTimestampMs     int64
	hasFindings         bool
}

// openIncident is the latest incident of one attacker type, still open to more logins.
type openIncident struct {
	firstTimestampMs int64
	lastTimestampMs  int64
	isNoticed        bool
}

type falseAlarmKey struct {
	dbUser        string
	clientAddress string
}

// NewLoginGrader returns an empty grader. An attacker's logins belong to the same incident while each
// follows the previous one within incidentGap.
func NewLoginGrader(incidentGap time.Duration) (*LoginGrader, error) {
	if incidentGap < time.Millisecond {
		return nil, fmt.Errorf("incident gap must be at least 1 millisecond, got %v", incidentGap)
	}
	return &LoginGrader{
		incidentGapMs:    incidentGap.Milliseconds(),
		profileGrades:    make(map[genpb.AttackerProfile]*AttackerProfileGrade),
		openIncidents:    make(map[genpb.AttackerProfile]*openIncident),
		checkGrades:      make(map[modelpb.LoginCheck]*CheckGrade),
		falseAlarmCounts: make(map[falseAlarmKey]int64),
	}, nil
}

// Add grades one finding.
func (g *LoginGrader) Add(finding *findingpb.LoginFinding) error {
	event := finding.GetEvent()
	if event == nil {
		return fmt.Errorf("finding has no event")
	}
	if g.hasFindings && event.GetTimestampMs() < g.lastTimestampMs {
		return fmt.Errorf("finding at %d precedes the previous finding at %d; findings must be in time order", event.GetTimestampMs(), g.lastTimestampMs)
	}
	if !g.hasFindings {
		g.firstTimestampMs = event.GetTimestampMs()
	}
	g.hasFindings = true
	g.lastTimestampMs = event.GetTimestampMs()

	isAttack := event.GetIsGroundTruthAnomalous()
	isFlagged := finding.GetIsFlagged()
	if finding.GetIsIgnored() && !isAttack {
		g.ignoredNormalLogins++
		return nil
	}

	switch {
	case isAttack && isFlagged:
		g.overall.TruePositives++
	case isAttack:
		g.overall.FalseNegatives++
	case isFlagged:
		g.overall.FalsePositives++
		g.falseAlarmCounts[falseAlarmKey{dbUser: event.GetDbUser(), clientAddress: event.GetClientAddress()}]++
	default:
		g.overall.TrueNegatives++
	}

	for _, firedCheck := range finding.GetFiredChecks() {
		checkGrade := g.checkGrades[firedCheck.GetCheck()]
		if checkGrade == nil {
			checkGrade = &CheckGrade{Check: firedCheck.GetCheck()}
			g.checkGrades[firedCheck.GetCheck()] = checkGrade
		}
		if isAttack {
			checkGrade.FiredOnAttacks++
			if checkGrade.FiredOnAttacksByProfile == nil {
				checkGrade.FiredOnAttacksByProfile = make(map[string]int64)
			}
			checkGrade.FiredOnAttacksByProfile[event.GetGroundTruthProfile().String()]++
		} else {
			checkGrade.FiredOnNormalLogins++
		}
	}

	if isAttack {
		g.addAttackLogin(event.GetGroundTruthProfile(), event.GetTimestampMs(), isFlagged)
	}
	return nil
}

func (g *LoginGrader) addAttackLogin(attackerProfile genpb.AttackerProfile, timestampMs int64, isFlagged bool) {
	profileGrade := g.profileGrades[attackerProfile]
	if profileGrade == nil {
		profileGrade = &AttackerProfileGrade{AttackerProfile: attackerProfile}
		g.profileGrades[attackerProfile] = profileGrade
	}
	profileGrade.Logins++
	if isFlagged {
		profileGrade.FlaggedLogins++
	}

	incident := g.openIncidents[attackerProfile]
	if incident == nil || timestampMs-incident.lastTimestampMs > g.incidentGapMs {
		incident = &openIncident{firstTimestampMs: timestampMs}
		g.openIncidents[attackerProfile] = incident
		profileGrade.Incidents++
	}
	incident.lastTimestampMs = timestampMs
	if isFlagged && !incident.isNoticed {
		incident.isNoticed = true
		profileGrade.NoticedIncidents++
		profileGrade.AlertDelaysMs = append(profileGrade.AlertDelaysMs, timestampMs-incident.firstTimestampMs)
	}
}

// Report returns the grade so far. Attacker types and checks are sorted by their enum number.
func (g *LoginGrader) Report() LoginGradeReport {
	report := LoginGradeReport{
		Overall:             g.overall,
		IgnoredNormalLogins: g.ignoredNormalLogins,
		FirstTimestampMs:    g.firstTimestampMs,
		LastTimestampMs:     g.lastTimestampMs,
	}
	for _, profileGrade := range g.profileGrades {
		profileGradeCopy := *profileGrade
		profileGradeCopy.AlertDelaysMs = append([]int64(nil), profileGrade.AlertDelaysMs...)
		report.AttackerProfiles = append(report.AttackerProfiles, profileGradeCopy)
	}
	sort.Slice(report.AttackerProfiles, func(i, j int) bool {
		return report.AttackerProfiles[i].AttackerProfile < report.AttackerProfiles[j].AttackerProfile
	})
	for _, checkGrade := range g.checkGrades {
		checkGradeCopy := *checkGrade
		checkGradeCopy.FiredOnAttacksByProfile = make(map[string]int64, len(checkGrade.FiredOnAttacksByProfile))
		for profileName, firings := range checkGrade.FiredOnAttacksByProfile {
			checkGradeCopy.FiredOnAttacksByProfile[profileName] = firings
		}
		report.Checks = append(report.Checks, checkGradeCopy)
	}
	sort.Slice(report.Checks, func(i, j int) bool { return report.Checks[i].Check < report.Checks[j].Check })
	for key, flaggedLogins := range g.falseAlarmCounts {
		report.FalseAlarmSources = append(report.FalseAlarmSources, FalseAlarmSource{DbUser: key.dbUser, ClientAddress: key.clientAddress, FlaggedLogins: flaggedLogins})
	}
	sort.Slice(report.FalseAlarmSources, func(i, j int) bool {
		left, right := report.FalseAlarmSources[i], report.FalseAlarmSources[j]
		if left.FlaggedLogins != right.FlaggedLogins {
			return left.FlaggedLogins > right.FlaggedLogins
		}
		if left.DbUser != right.DbUser {
			return left.DbUser < right.DbUser
		}
		return left.ClientAddress < right.ClientAddress
	})
	return report
}

// SeedAverage is the mean of each seed's metrics, so every seed counts equally however many logins it has.
type SeedAverage struct {
	SeedCount      int     `json:"seed_count"`
	Precision      float64 `json:"precision"`
	Recall         float64 `json:"recall"`
	F1             float64 `json:"f1"`
	FalseAlarmRate float64 `json:"false_alarm_rate"`
	// Mean over attacker types of each type's recall, so a rare type counts as much as a common one.
	TypeAverageRecall         float64 `json:"type_average_recall"`
	TypeAverageIncidentRecall float64 `json:"type_average_incident_recall"`
	FalseAlarmsPerDay         float64 `json:"false_alarms_per_day"`
	// Per attacker type, the mean login recall and incident recall over the seeds that had that type.
	RecallByAttackerProfile         map[string]float64 `json:"recall_by_attacker_profile"`
	IncidentRecallByAttackerProfile map[string]float64 `json:"incident_recall_by_attacker_profile"`
	// Per attacker type, the mean over seeds of the median time to first alert, in seconds. Seeds where
	// the type was never noticed are left out.
	MedianAlertDelaySecondsByAttackerProfile map[string]float64 `json:"median_alert_delay_seconds_by_attacker_profile"`
	// Counts summed over all seeds.
	TotalCounts ConfusionCounts `json:"total_counts"`
}

// AverageSeedReports averages the metrics of several seeds' reports.
func AverageSeedReports(reports []LoginGradeReport) SeedAverage {
	average := SeedAverage{
		SeedCount:                                len(reports),
		RecallByAttackerProfile:                  make(map[string]float64),
		IncidentRecallByAttackerProfile:          make(map[string]float64),
		MedianAlertDelaySecondsByAttackerProfile: make(map[string]float64),
	}
	if len(reports) == 0 {
		return average
	}
	seedsWithProfile := make(map[string]int)
	seedsWithAlertDelay := make(map[string]int)
	for _, report := range reports {
		average.TypeAverageRecall += report.TypeAverageRecall()
		average.TypeAverageIncidentRecall += report.TypeAverageIncidentRecall()
		average.FalseAlarmsPerDay += report.FalseAlarmsPerDay()
		average.Precision += report.Overall.Precision()
		average.Recall += report.Overall.Recall()
		average.F1 += report.Overall.F1()
		average.FalseAlarmRate += report.Overall.FalseAlarmRate()
		average.TotalCounts.add(report.Overall)
		for _, profileGrade := range report.AttackerProfiles {
			profileName := profileGrade.AttackerProfile.String()
			average.RecallByAttackerProfile[profileName] += profileGrade.Recall()
			average.IncidentRecallByAttackerProfile[profileName] += profileGrade.IncidentRecall()
			seedsWithProfile[profileName]++
			if len(profileGrade.AlertDelaysMs) > 0 {
				average.MedianAlertDelaySecondsByAttackerProfile[profileName] += profileGrade.MedianAlertDelay().Seconds()
				seedsWithAlertDelay[profileName]++
			}
		}
	}
	seedCount := float64(len(reports))
	average.Precision /= seedCount
	average.Recall /= seedCount
	average.F1 /= seedCount
	average.FalseAlarmRate /= seedCount
	average.TypeAverageRecall /= seedCount
	average.TypeAverageIncidentRecall /= seedCount
	average.FalseAlarmsPerDay /= seedCount
	for profileName, seeds := range seedsWithAlertDelay {
		average.MedianAlertDelaySecondsByAttackerProfile[profileName] /= float64(seeds)
	}
	for profileName, seeds := range seedsWithProfile {
		average.RecallByAttackerProfile[profileName] /= float64(seeds)
		average.IncidentRecallByAttackerProfile[profileName] /= float64(seeds)
	}
	return average
}
