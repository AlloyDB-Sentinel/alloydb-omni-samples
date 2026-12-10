package service

import (
	"math"

	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

const notScoredConfidence = 0.0

// NGramScoringModel adapts complete, nonoverlapping action windows to Model.
// A pending finding has window_complete=false and is not a detection decision.
// Instances belong to one batch/file request and are not safe for concurrent use.
type NGramScoringModel struct {
	scorer       *NGramWindowScorer
	windowLength int
	buffer       []string
	actionsSeen  int64
	lastScoreErr error
}

var _ Model = (*NGramScoringModel)(nil)

func NewNGramScoringModel(pb *modelpb.Model) (*NGramScoringModel, error) {
	scorer, err := NewNGramWindowScorer(pb)
	if err != nil {
		return nil, err
	}
	return &NGramScoringModel{
		scorer: scorer, windowLength: scorer.WindowLength(),
		buffer: make([]string, 0, scorer.WindowLength()),
	}, nil
}

func (m *NGramScoringModel) threshold() float64 { return m.scorer.Threshold() }

// windowConfidence is a bounded distance transform, not an anomaly probability.
func windowConfidence(score, threshold float64) float64 {
	d := math.Abs(score - threshold)
	if math.IsNaN(d) {
		return 0
	}
	if math.IsInf(d, 0) {
		return 1
	}
	return d / (1 + d)
}

// Predict ignores empty actions and emits one finding per input entry. Only the
// entry completing a calibrated window carries its decision, score and range.
func (m *NGramScoringModel) Predict(entry *modelpb.AuditLogEntry) *modelpb.AnomalyFinding {
	features, err := common.Extract(entry)
	if err != nil {
		return &modelpb.AnomalyFinding{}
	}
	finding := generateAnomalyFinding(entry, false, notScoredConfidence)
	finding.SetWindowComplete(false)
	action, err := common.ParseActionType(features.QueryTemplate)
	if err != nil {
		m.buffer = m.buffer[:0]
		m.lastScoreErr = err
		return finding
	}
	if action == "" {
		return finding
	}
	m.actionsSeen++
	m.buffer = append(m.buffer, action)
	if len(m.buffer) < m.windowLength {
		return finding
	}
	window, err := m.scorer.Score(m.buffer)
	m.buffer = m.buffer[:0]
	m.lastScoreErr = err
	if err != nil || !m.scorer.HasThreshold() {
		return finding
	}
	finding.SetIsAnomalousPredict(window.GetIsAnomalous())
	finding.SetConfidenceScore(windowConfidence(window.GetScore(), m.threshold()))
	finding.SetWindowComplete(true)
	finding.SetWindowStartAction(m.actionsSeen - int64(m.windowLength))
	finding.SetWindowEndAction(m.actionsSeen)
	finding.SetWindowScore(window.GetScore())
	return finding
}

// ResetLiveCounts starts a fresh request without carrying actions across batches.
func (m *NGramScoringModel) ResetLiveCounts() {
	m.buffer = m.buffer[:0]
	m.actionsSeen = 0
	m.lastScoreErr = nil
}

// TakeLastScoreError lets the server log a failed window once. An error resets
// the window and yields a pending finding rather than a valid normal decision.
func (m *NGramScoringModel) TakeLastScoreError() error {
	err := m.lastScoreErr
	m.lastScoreErr = nil
	return err
}
