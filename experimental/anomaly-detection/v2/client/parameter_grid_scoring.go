package main

import (
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	scorer "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/service"
	"google.golang.org/protobuf/proto"
)

var errGridLimit = errors.New("grid prefix complete")

type gridOrderScores struct{ Calibration, Validation []float64 }

type gridScoreCache struct {
	Window                                                                   int
	CalibrationActions, ValidationActions, TrailingActions, AnomalousActions int64
	ExpectedAnomalous                                                        []bool
	Orders                                                                   map[int]gridOrderScores
}

type gridMetrics struct {
	TP, FP, TN, FN              int64
	Precision, Recall, Accuracy *float64
}

func gridModelOrder(model *modelpb.Model, maxN int) (*modelpb.Model, error) {
	if !model.HasNgramHistogram() || maxN < 1 || maxN > int(model.GetNgramHistogram().GetConfig().GetMaxN()) {
		return nil, fmt.Errorf("invalid model order prefix")
	}
	result := proto.Clone(model).(*modelpb.Model)
	s := result.GetNgramHistogram()
	s.GetConfig().SetMaxN(int32(maxN))
	s.GetModelData().SetHistograms(s.GetModelData().GetHistograms()[:maxN])
	s.ClearCalibration()
	return result, nil
}

// The production scorer is called for each prefix model. Reusing learned
// per-order statistics avoids retraining; direct scoring preserves exact tie behavior.
func gridScoreFile(ctx context.Context, path string, limit int64, width int, models map[int]*scorer.NGramWindowScorer, normalOnly bool) (map[int][]float64, []bool, int64, int64, error) {
	scores := map[int][]float64{}
	for order := range models {
		scores[order] = []float64{}
	}
	labels := []bool{}
	actions := make([]string, 0, width)
	var total, anomalies, inWindow int64
	err := common.IngestBinProtoStream(ctx, path, func(e *modelpb.AuditLogEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if common.ActionType(e.GetNormalizedQueryTemplate()) == "" {
			return fmt.Errorf("empty grid action")
		}
		if normalOnly && e.GetIsGroundTruthAnomalous() {
			return fmt.Errorf("anomalous action in normal calibration")
		}
		total++
		actions = append(actions, common.ActionType(e.GetNormalizedQueryTemplate()))
		if e.GetIsGroundTruthAnomalous() {
			anomalies++
			inWindow++
		}
		if len(actions) == width {
			for order, s := range models {
				window, err := s.Score(actions)
				if err != nil {
					return err
				}
				scores[order] = append(scores[order], window.GetScore())
			}
			labels = append(labels, inWindow > 0)
			actions = actions[:0]
			inWindow = 0
		}
		if limit > 0 && total == limit {
			return errGridLimit
		}
		return nil
	})
	if errors.Is(err, errGridLimit) {
		err = nil
	}
	if err == nil && limit > 0 && total != limit {
		err = fmt.Errorf("calibration prefix too short: %d < %d", total, limit)
	}
	return scores, labels, anomalies, total, err
}

func gridEvaluate(scores []float64, labels []bool, threshold float64) (gridMetrics, error) {
	if len(scores) != len(labels) {
		return gridMetrics{}, fmt.Errorf("score/label alignment error")
	}
	m := gridMetrics{}
	for i, score := range scores {
		if math.IsNaN(score) || math.IsInf(score, 0) {
			return m, fmt.Errorf("nonfinite score")
		}
		flagged := score > threshold
		switch {
		case labels[i] && flagged:
			m.TP++
		case labels[i]:
			m.FN++
		case flagged:
			m.FP++
		default:
			m.TN++
		}
	}
	m.Precision = ratio(m.TP, m.TP+m.FP)
	m.Recall = ratio(m.TP, m.TP+m.FN)
	m.Accuracy = ratio(m.TP+m.TN, int64(len(labels)))
	return m, nil
}
