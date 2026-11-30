package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	clientpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/client/proto"
)

func gridInts(text string) ([]int, error) {
	values := []int{}
	seen := map[int]bool{}
	for _, part := range strings.Split(text, ",") {
		v, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || v < 1 || seen[v] {
			return nil, fmt.Errorf("require distinct positive integers: %s", text)
		}
		values = append(values, v)
		seen[v] = true
	}
	sort.Ints(values)
	return values, nil
}

func gridPercentiles(text string) ([]float64, error) {
	values := []float64{}
	seen := map[float64]bool{}
	for _, part := range strings.Split(text, ",") {
		v, err := strconv.ParseFloat(strings.TrimSpace(part), 64)
		if err != nil || math.IsNaN(v) || v <= 0 || v >= 1 || seen[v] {
			return nil, fmt.Errorf("require distinct percentiles in (0,1)")
		}
		values = append(values, v)
		seen[v] = true
	}
	sort.Float64s(values)
	return values, nil
}

func gridApplyAnomalyOverride(c *clientpb.MarkovExperimentConfig, o options) error {
	if o.gridMatchTrainingUnigrams {
		if o.gridAnomalyAlphabet != "" || o.gridAnomalyPreferred != "" {
			return fmt.Errorf("matched unigrams cannot be combined with anomaly alphabet/preference overrides")
		}
		a := c.GetIndependentAnomalies()
		if a == nil {
			return fmt.Errorf("matched unigrams require independent anomalies")
		}
		a.SetAlphabetConfigPaths(nil)
		a.SetPreferredTemplates(nil)
		a.ClearPreferredProbability()
		a.SetMatchTrainingUnigrams(true)
		return validateIndependentAnomalies(c)
	}
	if o.gridAnomalyAlphabet == "" {
		if o.gridAnomalyPreferred != "" {
			return fmt.Errorf("preferred anomaly override requires an explicit alphabet config")
		}
		return nil
	}
	path, err := filepath.Abs(o.gridAnomalyAlphabet)
	if err != nil {
		return err
	}
	if _, err = os.ReadFile(path); err != nil {
		return err
	}
	a := c.GetIndependentAnomalies()
	if a == nil {
		return fmt.Errorf("anomaly override requires independent generation")
	}
	a.SetAlphabetConfigPaths([]string{path})
	a.SetPreferredTemplates(nil)
	a.ClearPreferredProbability()
	if o.gridAnomalyPreferred != "" {
		a.SetPreferredTemplates([]string{o.gridAnomalyPreferred})
		a.SetPreferredProbability(o.gridAnomalyPreferredProbability)
	}
	return validateIndependentAnomalies(c)
}
