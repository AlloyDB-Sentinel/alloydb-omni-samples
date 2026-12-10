package main

import (
	"bytes"
	"context"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	clientpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/client/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	auditpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"google.golang.org/protobuf/encoding/protodelim"
)

func TestMatchedUnigramsKeepCountsButRemoveTrainingOrder(t *testing.T) {
	for _, counts := range []map[string]int{{"SELECT": 975, "UPDATE": 25}, {"CREATE": 365, "ALTER": 146, "SELECT": 270, "VACUUM": 219}} {
		root := t.TempDir()
		keys := []string{}
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		paths := []string{}
		for reverse := 0; reverse < 2; reverse++ {
			path := filepath.Join(root, []string{"forward.binproto", "reverse.binproto"}[reverse])
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			for j := range keys {
				i := j
				if reverse == 1 {
					i = len(keys) - j - 1
				}
				for n := 0; n < counts[keys[i]]; n++ {
					e := &auditpb.AuditLogEntry{}
					e.SetNormalizedQueryTemplate(keys[i])
					e.SetQueryStatement(keys[i] + " example")
					e.SetTimestampMs(int64(n))
					if _, err := protodelim.MarshalTo(f, e); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			paths = append(paths, path)
		}
		c := &clientpb.MarkovExperimentConfig{}
		a := &clientpb.IndependentAnomalyConfig{}
		a.SetMatchTrainingUnigrams(true)
		c.SetIndependentAnomalies(a)
		if err := validateIndependentAnomalies(c); err != nil {
			t.Fatal(err)
		}
		for _, budget := range []int64{0, 1, 37, 1000} {
			var reference []byte
			for index, path := range paths {
				dir := t.TempDir()
				if err := generateMatchedUnigramAnomalies(context.Background(), c, path, dir, budget, 44); err != nil {
					t.Fatal(err)
				}
				output := filepath.Join(dir, "anomaly/logs.binproto")
				data, err := os.ReadFile(output)
				if err != nil {
					t.Fatal(err)
				}
				if index == 0 {
					reference = data
				} else if !bytes.Equal(reference, data) {
					t.Fatal("normal training order influenced shuffled anomalies")
				}
				seen := map[string]int{}
				var n int64
				var previous int64 = -1
				sequence := []string{}
				if err := common.IngestBinProtoStream(context.Background(), output, func(e *auditpb.AuditLogEntry) error {
					if e.GetTimestampMs() < previous || e.GetIsGroundTruthAnomalous() {
						t.Fatal("bad timestamps or source labels")
					}
					previous = e.GetTimestampMs()
					if n < budget {
						seen[common.ActionType(e.GetNormalizedQueryTemplate())]++
						sequence = append(sequence, e.GetNormalizedQueryTemplate())
					}
					n++
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if n != budget+1 {
					t.Fatal("lookahead changed anomaly budget")
				}
				for k, count := range counts {
					if math.Abs(float64(seen[k])-float64(budget)*float64(count)/1000) >= 1 {
						t.Fatalf("quota mismatch %s: %v", k, seen)
					}
				}
				for k := range seen {
					if _, ok := counts[k]; !ok {
						t.Fatal("foreign action")
					}
				}
				if budget == 1000 {
					if !reflect.DeepEqual(seen, counts) {
						t.Fatal("exact quotas changed")
					}
					if sort.StringsAreSorted(sequence) {
						t.Fatal("training action blocks were retained")
					}
				}
			}
		}
	}
}

func TestMatchedUnigramsRejectBiasAndExplicitAlphabet(t *testing.T) {
	for _, kind := range []string{"preferred", "alphabet"} {
		c := &clientpb.MarkovExperimentConfig{}
		a := &clientpb.IndependentAnomalyConfig{}
		a.SetMatchTrainingUnigrams(true)
		c.SetIndependentAnomalies(a)
		if kind == "preferred" {
			a.SetPreferredTemplates([]string{"UPDATE"})
		} else {
			a.SetAlphabetConfigPaths([]string{"foreign.textproto"})
		}
		if validateIndependentAnomalies(c) == nil {
			t.Fatal("accepted incompatible matched-unigram settings")
		}
	}
	c, err := readExperiment("configs/maintenance_user.textproto")
	if err != nil {
		t.Fatal(err)
	}
	if err := gridApplyAnomalyOverride(c, options{gridMatchTrainingUnigrams: true}); err != nil {
		t.Fatal(err)
	}
	a := c.GetIndependentAnomalies()
	if !a.GetMatchTrainingUnigrams() || len(a.GetPreferredTemplates()) != 0 || a.HasPreferredProbability() {
		t.Fatal("grid retained 90% ALTER bias")
	}
	if gridApplyAnomalyOverride(c, options{gridMatchTrainingUnigrams: true, gridAnomalyAlphabet: "foreign.textproto"}) == nil {
		t.Fatal("accepted external alphabet override")
	}
}
