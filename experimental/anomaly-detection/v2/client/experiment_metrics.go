package main

import (
	"fmt"
	"math"
	"sort"
	"strconv"

	clientpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/client/proto"
	predictionpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/proto"
)

// Metrics are recomputed from counts; undefined ratios remain absent, not zero.
type sweepMetrics struct {
	Precision, Recall, Accuracy, FPR, F1, F2, SegmentRecall *float64
	TP, FP, TN, FN, CompleteWindows, TrailingActions        int64
	Threshold                                               float64
}

type sweepRow struct {
	Parameter string
	Value     float64
	Repeat    int
	Directory string
	Metrics   sweepMetrics
}

func ratio(a, b int64) *float64 {
	if b == 0 {
		return nil
	}
	v := float64(a) / float64(b)
	return &v
}

func metricsFromReport(r *clientpb.WindowEvaluationReport, s *predictionpb.WindowScoreReport) sweepMetrics {
	tp, fp, tn, fn := r.GetTruePositives(), r.GetFalsePositives(), r.GetTrueNegatives(), r.GetFalseNegatives()
	return sweepMetrics{
		Precision: ratio(tp, tp+fp), Recall: ratio(tp, tp+fn), Accuracy: ratio(tp+tn, tp+fp+tn+fn),
		FPR: ratio(fp, fp+tn), F1: ratio(2*tp, 2*tp+fp+fn), F2: ratio(5*tp, 5*tp+4*fn+fp),
		SegmentRecall: ratio(r.GetDetectedSegments(), r.GetScoredSegments()), TP: tp, FP: fp, TN: tn, FN: fn,
		CompleteWindows: s.GetCompleteWindows(), TrailingActions: s.GetTrailingActions(), Threshold: s.GetThreshold(),
	}
}

func metricValues(m sweepMetrics) []*float64 {
	return []*float64{m.Precision, m.Recall, m.Accuracy, m.FPR, m.F1, m.F2, m.SegmentRecall}
}

var metricNames = []string{"precision", "recall", "accuracy", "false_positive_rate", "f1", "f2", "segment_recall"}

func number(v *float64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatFloat(*v, 'g', 10, 64)
}

type aggregatePoint struct {
	Value     float64
	Means, SD []float64
	N         []int
}

func aggregate(rows []sweepRow) map[string][]aggregatePoint {
	grouped := map[string]map[float64][]sweepRow{}
	for _, r := range rows {
		if grouped[r.Parameter] == nil {
			grouped[r.Parameter] = map[float64][]sweepRow{}
		}
		grouped[r.Parameter][r.Value] = append(grouped[r.Parameter][r.Value], r)
	}
	result := map[string][]aggregatePoint{}
	for name, values := range grouped {
		for value, trials := range values {
			p := aggregatePoint{Value: value, Means: make([]float64, 7), SD: make([]float64, 7), N: make([]int, 7)}
			for _, r := range trials {
				for j, v := range metricValues(r.Metrics) {
					if v != nil {
						p.Means[j] += *v
						p.N[j]++
					}
				}
			}
			for j := range p.Means {
				if p.N[j] > 0 {
					p.Means[j] /= float64(p.N[j])
				}
			}
			for _, r := range trials {
				for j, v := range metricValues(r.Metrics) {
					if v != nil {
						p.SD[j] += math.Pow(*v-p.Means[j], 2)
					}
				}
			}
			for j := range p.SD {
				if p.N[j] > 1 {
					p.SD[j] = math.Sqrt(p.SD[j] / float64(p.N[j]-1))
				} else {
					p.SD[j] = 0
				}
			}
			result[name] = append(result[name], p)
		}
		sort.Slice(result[name], func(i, j int) bool { return result[name][i].Value < result[name][j].Value })
	}
	return result
}

func aggregateMetric(p aggregatePoint, index int) string {
	if p.N[index] == 0 {
		return "undefined"
	}
	return fmt.Sprintf("%.4f", p.Means[index])
}
