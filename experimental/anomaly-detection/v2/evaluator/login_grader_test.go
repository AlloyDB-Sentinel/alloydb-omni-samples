package evaluator

import (
	"math"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	findingpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

const (
	normalLogin           = genpb.AttackerProfile_ATTACKER_PROFILE_UNSPECIFIED
	burstAttacker         = genpb.AttackerProfile_ATTACKER_PROFILE_BURST_ATTACKER
	stolenCredentials     = genpb.AttackerProfile_ATTACKER_PROFILE_STOLEN_CREDENTIALS
	millisecondsPerMinute = int64(time.Minute / time.Millisecond)
)

func newGradedFinding(minute int64, dbUser string, attackerProfile genpb.AttackerProfile, isFlagged bool, firedChecks ...modelpb.LoginCheck) *findingpb.LoginFinding {
	event := &genpb.ConnectionEvent{}
	event.SetTimestampMs(minute * millisecondsPerMinute)
	event.SetDbUser(dbUser)
	event.SetClientAddress("10.0.0.1")
	event.SetGroundTruthProfile(attackerProfile)
	event.SetIsGroundTruthAnomalous(attackerProfile != normalLogin)
	finding := &findingpb.LoginFinding{}
	finding.SetEvent(event)
	finding.SetIsFlagged(isFlagged)
	var results []*findingpb.LoginCheckResult
	for _, check := range firedChecks {
		result := &findingpb.LoginCheckResult{}
		result.SetCheck(check)
		results = append(results, result)
	}
	finding.SetFiredChecks(results)
	return finding
}

func isClose(got, want float64) bool {
	return math.Abs(got-want) < 1e-9
}

func TestConfusionCountsMetrics(t *testing.T) {
	counts := ConfusionCounts{TruePositives: 8, FalsePositives: 2, TrueNegatives: 88, FalseNegatives: 2}
	if !isClose(counts.Precision(), 0.8) || !isClose(counts.Recall(), 0.8) || !isClose(counts.F1(), 0.8) {
		t.Errorf("precision, recall, F1 = %v, %v, %v, want 0.8 each", counts.Precision(), counts.Recall(), counts.F1())
	}
	if !isClose(counts.FalseAlarmRate(), 2.0/90) {
		t.Errorf("FalseAlarmRate() = %v, want %v", counts.FalseAlarmRate(), 2.0/90)
	}
	var empty ConfusionCounts
	if empty.Precision() != 0 || empty.Recall() != 0 || empty.F1() != 0 || empty.FalseAlarmRate() != 0 {
		t.Errorf("empty counts metrics = %v, %v, %v, %v, want 0 each", empty.Precision(), empty.Recall(), empty.F1(), empty.FalseAlarmRate())
	}
}

func TestLoginGraderReport(t *testing.T) {
	grader, err := NewLoginGrader(30 * time.Minute)
	if err != nil {
		t.Fatalf("NewLoginGrader() error = %v", err)
	}
	ignoredHealthCheck := newGradedFinding(0, "alloydbadmin", normalLogin, false)
	ignoredHealthCheck.SetIsIgnored(true)
	findings := []*findingpb.LoginFinding{
		ignoredHealthCheck,
		newGradedFinding(1, "alice", normalLogin, false),
		newGradedFinding(2, "erin", normalLogin, true, modelpb.LoginCheck_LOGIN_CHECK_NEW_DB_USER),
		newGradedFinding(3, "erin", normalLogin, true, modelpb.LoginCheck_LOGIN_CHECK_NEW_DB_USER),
		// First burst: 2 logins, 1 flagged, so it was noticed.
		newGradedFinding(10, "postgres", burstAttacker, false),
		newGradedFinding(11, "postgres", burstAttacker, true, modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGIN_BURST),
		// Second burst more than 30 minutes later: a new incident, never flagged.
		newGradedFinding(60, "postgres", burstAttacker, false),
		// Stolen credentials: one login, missed, but its new-address check still fired.
		newGradedFinding(70, "bob", stolenCredentials, false, modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_ADDRESS),
	}
	for _, finding := range findings {
		if err := grader.Add(finding); err != nil {
			t.Fatalf("Add() error = %v", err)
		}
	}
	report := grader.Report()

	wantOverall := ConfusionCounts{TruePositives: 1, FalsePositives: 2, TrueNegatives: 1, FalseNegatives: 3}
	if report.Overall != wantOverall {
		t.Errorf("Overall = %+v, want %+v", report.Overall, wantOverall)
	}
	if report.IgnoredNormalLogins != 1 {
		t.Errorf("IgnoredNormalLogins = %d, want 1", report.IgnoredNormalLogins)
	}

	wantProfiles := []AttackerProfileGrade{
		// The first burst started at minute 10 and was first flagged at minute 11.
		{AttackerProfile: burstAttacker, Logins: 3, FlaggedLogins: 1, Incidents: 2, NoticedIncidents: 1, AlertDelaysMs: []int64{millisecondsPerMinute}},
		{AttackerProfile: stolenCredentials, Logins: 1, FlaggedLogins: 0, Incidents: 1, NoticedIncidents: 0},
	}
	if diff := cmp.Diff(wantProfiles, report.AttackerProfiles, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("AttackerProfiles mismatch (-want +got):\n%s", diff)
	}

	// Burst recall 1/3 and stolen credentials 0, so each type counting equally gives 1/6.
	if !isClose(report.TypeAverageRecall(), 1.0/6) || !isClose(report.TypeAverageIncidentRecall(), 0.25) {
		t.Errorf("TypeAverageRecall, TypeAverageIncidentRecall = %v, %v, want 1/6, 0.25", report.TypeAverageRecall(), report.TypeAverageIncidentRecall())
	}
	// 2 false alarms over the 70 minutes from the first finding to the last.
	wantFalseAlarmsPerDay := 2 / (70.0 / (24 * 60))
	if !isClose(report.FalseAlarmsPerDay(), wantFalseAlarmsPerDay) {
		t.Errorf("FalseAlarmsPerDay() = %v, want %v", report.FalseAlarmsPerDay(), wantFalseAlarmsPerDay)
	}

	wantChecks := []CheckGrade{
		{Check: modelpb.LoginCheck_LOGIN_CHECK_NEW_CLIENT_ADDRESS, FiredOnAttacks: 1,
			FiredOnAttacksByProfile: map[string]int64{stolenCredentials.String(): 1}},
		{Check: modelpb.LoginCheck_LOGIN_CHECK_NEW_DB_USER, FiredOnNormalLogins: 2},
		{Check: modelpb.LoginCheck_LOGIN_CHECK_FAILED_LOGIN_BURST, FiredOnAttacks: 1,
			FiredOnAttacksByProfile: map[string]int64{burstAttacker.String(): 1}},
	}
	if diff := cmp.Diff(wantChecks, report.Checks, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("Checks mismatch (-want +got):\n%s", diff)
	}

	if len(report.FalseAlarmSources) != 1 || report.FalseAlarmSources[0] != (FalseAlarmSource{DbUser: "erin", ClientAddress: "10.0.0.1", FlaggedLogins: 2}) {
		t.Errorf("FalseAlarmSources = %+v, want erin with 2", report.FalseAlarmSources)
	}
}

func TestLoginGraderCountsIgnoredAttackAsMissed(t *testing.T) {
	grader, err := NewLoginGrader(time.Hour)
	if err != nil {
		t.Fatalf("NewLoginGrader() error = %v", err)
	}
	ignoredAttack := newGradedFinding(0, "alloydbadmin", stolenCredentials, false)
	ignoredAttack.SetIsIgnored(true)
	if err := grader.Add(ignoredAttack); err != nil {
		t.Fatalf("Add() error = %v", err)
	}
	if got := grader.Report().Overall.FalseNegatives; got != 1 {
		t.Errorf("FalseNegatives = %d, want 1 so ignore rules can never hide an attack", got)
	}
}

func TestLoginGraderRejectsBadInput(t *testing.T) {
	if _, err := NewLoginGrader(0); err == nil {
		t.Errorf("NewLoginGrader(0) error = nil, want error")
	}
	grader, err := NewLoginGrader(time.Hour)
	if err != nil {
		t.Fatalf("NewLoginGrader() error = %v", err)
	}
	if err := grader.Add(&findingpb.LoginFinding{}); err == nil {
		t.Errorf("Add() without an event error = nil, want error")
	}
	if err := grader.Add(newGradedFinding(10, "alice", normalLogin, false)); err != nil {
		t.Fatalf("Add() error = %v", err)
	}
	if err := grader.Add(newGradedFinding(9, "alice", normalLogin, false)); err == nil {
		t.Errorf("Add() out of order error = nil, want error")
	}
}

func TestAverageSeedReports(t *testing.T) {
	reports := []LoginGradeReport{
		{
			Overall:          ConfusionCounts{TruePositives: 9, FalsePositives: 1, FalseNegatives: 1, TrueNegatives: 89},
			AttackerProfiles: []AttackerProfileGrade{{AttackerProfile: burstAttacker, Logins: 10, FlaggedLogins: 9, Incidents: 2, NoticedIncidents: 2}},
		},
		{
			Overall:          ConfusionCounts{TruePositives: 1, FalsePositives: 1, FalseNegatives: 1, TrueNegatives: 97},
			AttackerProfiles: []AttackerProfileGrade{{AttackerProfile: burstAttacker, Logins: 2, FlaggedLogins: 1, Incidents: 2, NoticedIncidents: 1}},
		},
	}
	average := AverageSeedReports(reports)
	// Each seed counts equally: (0.9 + 0.5) / 2, not 10 / 12.
	if !isClose(average.Precision, 0.7) || !isClose(average.Recall, 0.7) || !isClose(average.F1, 0.7) {
		t.Errorf("average precision, recall, F1 = %v, %v, %v, want 0.7 each", average.Precision, average.Recall, average.F1)
	}
	burstName := burstAttacker.String()
	if !isClose(average.RecallByAttackerProfile[burstName], 0.7) || !isClose(average.IncidentRecallByAttackerProfile[burstName], 0.75) {
		t.Errorf("burst recall, incident recall = %v, %v, want 0.7, 0.75",
			average.RecallByAttackerProfile[burstName], average.IncidentRecallByAttackerProfile[burstName])
	}
	if average.TotalCounts.TruePositives != 10 || average.SeedCount != 2 {
		t.Errorf("TotalCounts.TruePositives, SeedCount = %d, %d, want 10, 2", average.TotalCounts.TruePositives, average.SeedCount)
	}
	if empty := AverageSeedReports(nil); empty.SeedCount != 0 || empty.F1 != 0 {
		t.Errorf("AverageSeedReports(nil) = %+v, want zero", empty)
	}
}

func TestAttackerProfileGradeMedianAlertDelay(t *testing.T) {
	tests := []struct {
		alertDelaysMs []int64
		want          time.Duration
	}{
		{alertDelaysMs: nil, want: 0},
		{alertDelaysMs: []int64{3000, 1000, 2000}, want: 2 * time.Second},
		{alertDelaysMs: []int64{4000, 1000, 2000, 3000}, want: 2500 * time.Millisecond},
	}
	for _, test := range tests {
		grade := AttackerProfileGrade{AlertDelaysMs: test.alertDelaysMs}
		if got := grade.MedianAlertDelay(); got != test.want {
			t.Errorf("MedianAlertDelay() for %v = %v, want %v", test.alertDelaysMs, got, test.want)
		}
	}
}
