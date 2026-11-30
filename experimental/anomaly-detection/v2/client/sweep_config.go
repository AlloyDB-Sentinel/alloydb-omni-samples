package main

import (
	"fmt"
	"math"
	"sort"
	"strings"

	clientpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/client/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	"google.golang.org/protobuf/proto"
)

func sweepValues(name string, points int) ([]float64, error) {
	control := map[string]float64{"window_length": 300, "training_actions": 600000, "calibration_actions": 200000, "calibration_percentile": .99, "standard_deviation_floor_count": 1}[name]
	return sweepValuesWithControl(name, points, control)
}

func sweepValuesWithControl(name string, points int, control float64) ([]float64, error) {
	var lo, hi float64
	logarithmic := true
	switch name {
	case "baseline":
		return []float64{1}, nil
	case "window_length":
		lo, hi = 30, 3000
	case "training_actions":
		lo, hi = 50000, 2000000
	case "calibration_actions":
		lo, hi = 20000, 1000000
	case "calibration_percentile":
		lo, hi = .9, .9999
		logarithmic = false
	case "standard_deviation_floor_count":
		lo, hi = .1, 10
	case "max_n":
		return []float64{1, 2, 3}, nil
	default:
		return nil, fmt.Errorf("unknown sweep parameter %q", name)
	}
	values := make([]float64, points)
	for i := range values {
		t := float64(i) / float64(points-1)
		v := lo + (hi-lo)*t
		if logarithmic {
			v = math.Exp(math.Log(lo) + (math.Log(hi)-math.Log(lo))*t)
		}
		if name == "window_length" || strings.HasSuffix(name, "_actions") {
			v = math.Round(v)
		}
		if i > 0 && v <= values[i-1] {
			return nil, fmt.Errorf("too many points for %s", name)
		}
		values[i] = v
	}
	// Include the control setting in every grid so effect sizes have an anchor.
	if control < lo || control > hi {
		return values, nil
	}
	for _, value := range values {
		if value == control {
			return values, nil
		}
	}
	nearest := 1
	for i := 1; i < len(values)-1; i++ {
		if math.Abs(values[i]-control) < math.Abs(values[nearest]-control) {
			nearest = i
		}
	}
	values[nearest] = control
	sort.Float64s(values)
	return values, nil
}

// Apply controls before varying one parameter; reject incompatible trials before generation.
func applySweepControls(c *clientpb.MarkovExperimentConfig, o options) error {
	if o.sweepBaselineMaxN != 0 {
		c.GetTrainingConfig().SetMaxN(int32(o.sweepBaselineMaxN))
	}
	if o.sweepBaselineWindow != nil {
		if *o.sweepBaselineWindow < 1 || int64(*o.sweepBaselineWindow) > math.MaxInt32 {
			return fmt.Errorf("baseline window must be a positive int32")
		}
		c.GetTrainingConfig().SetWindowLength(int32(*o.sweepBaselineWindow))
	}
	if o.sweepBaselinePercentile != nil {
		c.SetCalibrationPercentile(*o.sweepBaselinePercentile)
	}
	n, window, p := c.GetTrainingConfig().GetMaxN(), c.GetTrainingConfig().GetWindowLength(), c.GetCalibrationPercentile()
	if n < 1 || n > common.MaxNGramOrder || window < n || (math.IsNaN(p) || math.IsInf(p, 0)) || p <= 0 || p >= 1 {
		return fmt.Errorf("require baseline max_n in [1,10], window >= max_n, and finite percentile strictly between 0 and 1")
	}
	return nil
}

// Preserve the supplied anomaly profiles and their relative positions/durations.
// The million-record baseline is action-based, not a simulated ten-week duration.
func sweepBaseline(base *clientpb.MarkovExperimentConfig) *clientpb.MarkovExperimentConfig {
	c := proto.Clone(base).(*clientpb.MarkovExperimentConfig)
	old := c.GetValidationActions()
	c.SetTrainingActions(600000)
	c.SetCalibrationActions(200000)
	c.SetValidationActions(200000)
	c.GetTrainingConfig().SetMaxN(3)
	c.GetTrainingConfig().SetWindowLength(300)
	c.SetCalibrationPercentile(.99)
	c.GetScoringConfig().SetStandardDeviationFloorCount(1)
	for _, s := range c.GetInjections() {
		start := s.GetStartAction() * 200000 / old
		end := (s.GetStartAction() + s.GetNumActions()) * 200000 / old
		s.SetStartAction(start)
		s.SetNumActions(end - start)
	}
	return c
}

func setSweepValue(c *clientpb.MarkovExperimentConfig, name string, value float64) {
	switch name {
	case "window_length":
		c.GetTrainingConfig().SetWindowLength(int32(value))
	case "max_n":
		c.GetTrainingConfig().SetMaxN(int32(value))
	case "training_actions":
		c.SetTrainingActions(int64(value))
	case "calibration_actions":
		c.SetCalibrationActions(int64(value))
	case "calibration_percentile":
		c.SetCalibrationPercentile(value)
	case "standard_deviation_floor_count":
		c.GetScoringConfig().SetStandardDeviationFloorCount(value)
	}
}

func linearWindowGrid(low, high, points int) ([]float64, error) {
	if low < 3 || high <= low || points < 2 || high-low < points-1 {
		return nil, fmt.Errorf("window range requires min>=3, max>min, and enough distinct integer settings")
	}
	values := make([]float64, points)
	for i := range values {
		values[i] = math.Round(float64(low) + float64(high-low)*float64(i)/float64(points-1))
	}
	return values, nil
}
