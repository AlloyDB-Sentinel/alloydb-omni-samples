package service

import (
	"fmt"
	"math"

	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"

	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

type readWindowBaselines struct {
	short VolumetricBaseline
	long  VolumetricBaseline
}

// ExcessiveDataReadsModel flags a read when either rolling row total exceeds its baseline.
// Each instance tracks one prediction stream, separate from training state.
type ExcessiveDataReadsModel struct {
	baselines   map[common.ExcessiveDataReadsKey]readWindowBaselines
	shortWindow *common.SlidingRowWindow
	longWindow  *common.SlidingRowWindow
	err         error
}

// NewExcessiveDataReadsModel loads and validates the saved hourly baselines.
func NewExcessiveDataReadsModel(pb *modelpb.Model) (*ExcessiveDataReadsModel, error) {
	if !pb.HasExcessiveDataReads() || len(pb.GetExcessiveDataReads().GetModelData().GetEntries()) == 0 {
		return nil, fmt.Errorf("excessive data reads model requires trained baselines")
	}
	shortDuration, longDuration, err := common.ExcessiveDataReadsWindowSizes(pb.GetExcessiveDataReads().GetConfig())
	if err != nil {
		return nil, err
	}
	shortWindow, _ := common.NewSlidingRowWindow(shortDuration)
	longWindow, _ := common.NewSlidingRowWindow(longDuration)
	m := &ExcessiveDataReadsModel{
		baselines:   make(map[common.ExcessiveDataReadsKey]readWindowBaselines),
		shortWindow: shortWindow,
		longWindow:  longWindow,
	}
	counts := make(map[[2]string]int)
	for _, entry := range pb.GetExcessiveDataReads().GetModelData().GetEntries() {
		key := common.ExcessiveDataReadsKey{
			DbName:     entry.GetDbName(),
			DbUser:     entry.GetDbUser(),
			HourOfWeek: entry.GetHourOfWeek(),
		}
		if _, exists := m.baselines[key]; exists || key.HourOfWeek < 0 || key.HourOfWeek >= common.ExcessiveDataReadsWeeklyHours {
			return nil, fmt.Errorf("invalid or duplicate excessive data reads baseline: %v", key)
		}
		short, err := loadReadWindowBaseline(entry.GetShortWindow())
		if err != nil {
			return nil, fmt.Errorf("short window for %v: %w", key, err)
		}
		long, err := loadReadWindowBaseline(entry.GetLongWindow())
		if err != nil {
			return nil, fmt.Errorf("long window for %v: %w", key, err)
		}
		m.baselines[key] = readWindowBaselines{short: short, long: long}
		counts[[2]string{key.DbName, key.DbUser}]++
	}
	for key, count := range counts {
		if count != common.ExcessiveDataReadsWeeklyHours {
			return nil, fmt.Errorf("excessive data reads model needs 168 hourly baselines for %v, got %d", key, count)
		}
	}
	return m, nil
}

func loadReadWindowBaseline(baseline *modelpb.VolumetricBaseline) (VolumetricBaseline, error) {
	if baseline == nil {
		return VolumetricBaseline{}, fmt.Errorf("missing baseline")
	}
	for _, value := range []float64{
		baseline.GetMean(), baseline.GetStdDev(),
		baseline.GetUpperThreshold(), baseline.GetDeviationMargin(),
	} {
		if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			return VolumetricBaseline{}, fmt.Errorf("invalid baseline")
		}
	}
	if baseline.GetUpperThreshold() != baseline.GetMean()+baseline.GetDeviationMargin() {
		return VolumetricBaseline{}, fmt.Errorf("inconsistent threshold")
	}
	return VolumetricBaseline{
		Mean:            baseline.GetMean(),
		StdDev:          baseline.GetStdDev(),
		UpperThreshold:  baseline.GetUpperThreshold(),
		DeviationMargin: baseline.GetDeviationMargin(),
	}, nil
}

// Predict returns nil on invalid input; Err reports the failure until reset.
func (m *ExcessiveDataReadsModel) Predict(entry *modelpb.AuditLogEntry) *modelpb.AnomalyFinding {
	if m.err != nil {
		return nil
	}
	feature, err := common.Extract(entry)
	if err != nil {
		m.err = err
		return nil
	}
	shortRows, err := m.shortWindow.Add(feature)
	if err != nil {
		m.err = err
		return nil
	}
	longRows, err := m.longWindow.Add(feature)
	if err != nil {
		m.err = err
		return nil
	}
	key := common.ExcessiveDataReadsKey{
		DbName:     feature.DbName,
		DbUser:     feature.DbUser,
		HourOfWeek: common.ExcessiveDataReadsHourOfWeek(feature.TimestampMs),
	}
	baselines, ok := m.baselines[key]
	finding := generateAnomalyFinding(entry, !ok, 1)
	finding.SetTimestampMs(feature.TimestampMs)
	if !ok {
		return finding
	}
	shortAnomalous, shortScore := scoreReadWindow(shortRows, baselines.short)
	longAnomalous, longScore := scoreReadWindow(longRows, baselines.long)
	if shortAnomalous || longAnomalous {
		finding.SetIsAnomalousPredict(true)
		finding.SetConfidenceScore(math.Max(shortScore, longScore))
	}
	return finding
}

func scoreReadWindow(rows int64, baseline VolumetricBaseline) (anomalous bool, score float64) {
	if float64(rows) <= baseline.UpperThreshold {
		return false, 0
	}
	if baseline.DeviationMargin == 0 {
		return true, 1
	}
	return true, 1 - baseline.DeviationMargin/(float64(rows)-baseline.Mean)
}

// Err returns the first input error since the last reset.
func (m *ExcessiveDataReadsModel) Err() error {
	return m.err
}

// ResetLiveCounts clears both windows and the input error.
func (m *ExcessiveDataReadsModel) ResetLiveCounts() {
	m.shortWindow.Reset()
	m.longWindow.Reset()
	m.err = nil
}
