package main

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	clientpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/client/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	auditpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
)

func TestRandomScheduleBudgetAndZeroGaps(t *testing.T) {
	sawAdjacent := false
	sawLeadingZero := false
	sawTrailingZero := false
	for seed := int64(0); seed < 1000; seed++ {
		chunks := randomAnomalySchedule(200000, 30, seed)
		var used, end int64
		for _, c := range chunks {
			if c.Start < end || c.Start+c.Length > 200000 || c.Length <= 0 || c.Length > 30 {
				t.Fatal("invalid chunk range")
			}
			used += c.Length
			end = c.Start + c.Length
		}
		if used != 2000 || len(chunks) != 67 || chunks[66].Length != 20 {
			t.Fatal("wrong exact budget/chunks")
		}
		if !reflect.DeepEqual(chunks, randomAnomalySchedule(200000, 30, seed)) {
			t.Fatal("nonreproducible schedule")
		}
		small := randomAnomalySchedule(400, 1, seed)
		sawAdjacent = sawAdjacent || small[1].Start == small[0].Start+1
		sawLeadingZero = sawLeadingZero || small[0].Start == 0
		sawTrailingZero = sawTrailingZero || small[len(small)-1].Start == 399
	}
	if !sawAdjacent || !sawLeadingZero || !sawTrailingZero {
		t.Fatal("placement must allow touching chunks and zero end gaps")
	}
}

func TestIndependentGraphUsesCompleteAlphabetAndIndependentWeights(t *testing.T) {
	normal := &genpb.QueryTemplateConfigs{}
	if err := prototext.Unmarshal([]byte(`markov_sampling {
 nodes {id:"a" template:{normalized_query_template:"A"} edges:{destination_id:"b" weight:1}}
 nodes {id:"b" template:{normalized_query_template:"B"}}
 start:{node_id:"a"}}`), normal); err != nil {
		t.Fatal(err)
	}
	before := proto.Clone(normal)
	c := &clientpb.MarkovExperimentConfig{}
	c.SetValidationActions(200000)
	c.SetIndependentAnomalies(&clientpb.IndependentAnomalyConfig{})
	if err := validateIndependentAnomalies(c); err != nil {
		t.Fatal(err)
	}
	graph, err := independentAnomalyGraph(normal, c.GetIndependentAnomalies(), 42)
	if err != nil {
		t.Fatal(err)
	}
	again, err := independentAnomalyGraph(normal, c.GetIndependentAnomalies(), 42)
	if err != nil {
		t.Fatal(err)
	}
	other, err := independentAnomalyGraph(normal, c.GetIndependentAnomalies(), 43)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(graph, again) || proto.Equal(graph, other) || !proto.Equal(normal, before) {
		t.Fatal("seed independence or input isolation failed")
	}
	for _, node := range graph.GetMarkovSampling().GetNodes() {
		if len(node.GetEdges()) != 2 {
			t.Fatal("anomaly graph must allow every action after every action")
		}
		var sum float64
		for _, edge := range node.GetEdges() {
			if edge.GetWeight() <= 0 {
				t.Fatal("unreachable action")
			}
			sum += edge.GetWeight()
		}
		if math.Abs(sum-1) > 1e-12 {
			t.Fatal("weights not normalized")
		}
	}
}
func sourceRecords(count int, step int64, prefix string) []byte {
	var b bytes.Buffer
	for i := 0; i < count; i++ {
		e := &auditpb.AuditLogEntry{}
		e.SetNormalizedQueryTemplate(fmt.Sprintf("%s%d", prefix, i))
		e.SetTimestampMs(int64(i) * step)
		protodelim.MarshalTo(&b, e)
	}
	return b.Bytes()
}
func TestIndependentInterleavingClockLabelsAndNormalSequence(t *testing.T) {
	// Two touching chunks; the interleaver must preserve distinct episode labels.
	schedule := anomalySchedule{TotalActions: 100, AnomalousActions: 2, Chunks: []anomalyChunk{{"first", 1, 1}, {"second", 2, 1}}}
	normal := sourceRecords(99, 10, "N")
	anomaly := sourceRecords(3, 1, "A")
	var b bytes.Buffer
	if err := interleaveIndependent(context.Background(), bytes.NewReader(normal), bytes.NewReader(anomaly), &b, schedule, 100); err != nil {
		t.Fatal(err)
	}
	reader := bytes.NewReader(b.Bytes())
	normalIndex := 0
	clock := int64(100)
	for i := 0; i < 100; i++ {
		e := &auditpb.AuditLogEntry{}
		if err := protodelim.UnmarshalFrom(reader, e); err != nil {
			t.Fatal(err)
		}
		if e.GetTimestampMs() != clock {
			t.Fatalf("position %d timestamp=%d want=%d", i, e.GetTimestampMs(), clock)
		}
		if i == 1 || i == 2 {
			id := "first"
			if i == 2 {
				id = "second"
			}
			if !e.GetIsGroundTruthAnomalous() || e.GetGroundTruthSegmentId() != id || e.GetNormalizedQueryTemplate() != fmt.Sprintf("A%d", i-1) {
				t.Fatal("incorrect anomaly record")
			}
			clock++
		} else {
			if e.GetIsGroundTruthAnomalous() || e.GetGroundTruthSegmentId() != "" || e.GetNormalizedQueryTemplate() != fmt.Sprintf("N%d", normalIndex) {
				t.Fatal("normal sequence polluted by anomaly stream")
			}
			normalIndex++
			clock += 10
		}
	}
	if reader.Len() != 0 || normalIndex != 98 {
		t.Fatal("incorrect output size")
	}
}
func TestIndependentValidationRejectsInexactBudgetAndMixedModes(t *testing.T) {
	c := &clientpb.MarkovExperimentConfig{}
	c.SetValidationActions(301)
	c.SetIndependentAnomalies(&clientpb.IndependentAnomalyConfig{})
	if validateIndependentAnomalies(c) == nil {
		t.Fatal("accepted inexact 1% budget")
	}
	c.SetValidationActions(400)
	c.SetInjections([]*genpb.MarkovInjection{{}})
	if validateIndependentAnomalies(c) == nil {
		t.Fatal("accepted conflicting validation modes")
	}
}

func TestIndependentAlphabetUnionsWeightedBucketAndMarkovTemplates(t *testing.T) {
	normal := &genpb.QueryTemplateConfigs{}
	if err := prototext.Unmarshal([]byte(`markov_sampling { nodes {id:"a" template:{normalized_query_template:"A"}} start:{node_id:"a"}}`), normal); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for i, text := range []string{
		`weighted_sampling {query_template_configs {template {normalized_query_template:"B"} probability_weight:1}}`,
		`bucket_sampling {query_template_configs {template {normalized_query_template:"C"}} query_template_configs {template {normalized_query_template:"A"}}}`,
	} {
		path := filepath.Join(t.TempDir(), fmt.Sprintf("alphabet-%d.textproto", i))
		if err := os.WriteFile(path, []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	a := &clientpb.IndependentAnomalyConfig{}
	a.SetAlphabetConfigPaths(paths)
	a.SetCompletionMinMs(1)
	a.SetCompletionMaxMs(10)
	graph, err := independentAnomalyGraph(normal, a, 42)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, node := range graph.GetMarkovSampling().GetNodes() {
		seen[node.GetTemplate().GetNormalizedQueryTemplate()] = true
	}
	if len(seen) != 3 || !seen["A"] || !seen["B"] || !seen["C"] {
		t.Fatalf("incorrect alphabet: %v", seen)
	}
}

func TestExplicitStandardAlphabetAndOptionalExpansion(t *testing.T) {
	normal := &genpb.QueryTemplateConfigs{}
	if err := prototext.Unmarshal([]byte(`markov_sampling { nodes {id:"z" template:{normalized_query_template:"Z"}} start:{node_id:"z"}}`), normal); err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	a := &clientpb.IndependentAnomalyConfig{}
	a.SetCompletionMinMs(1)
	a.SetCompletionMaxMs(10)
	a.SetAlphabetConfigPaths([]string{filepath.Join(root, "v1/client/markov_standard_user_config.textproto")})
	graph, err := independentAnomalyGraph(normal, a, 42)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.GetMarkovSampling().GetNodes()) != 3 {
		t.Fatal("standard alphabet must contain exactly three tokens")
	}
	for _, node := range graph.GetMarkovSampling().GetNodes() {
		if node.GetTemplate().GetNormalizedQueryTemplate() == "Z" {
			t.Fatal("explicit alphabet must not include the normal graph implicitly")
		}
	}
	a.SetAlphabetConfigPaths(append(a.GetAlphabetConfigPaths(), filepath.Join(root, "v1/client/markov_maintenance_user_config.textproto")))
	graph, err = independentAnomalyGraph(normal, a, 42)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.GetMarkovSampling().GetNodes()) != 6 {
		t.Fatal("optional alphabet expansion must add templates and deduplicate SELECT 1")
	}
}

func TestWriteHeavyGraphsStayDifferentAcrossSeeds(t *testing.T) {
	c, err := readExperiment("configs/standard_user.textproto")
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, c.GetGeneratorConfigPath()))
	if err != nil {
		t.Fatal(err)
	}
	normal := &genpb.QueryTemplateConfigs{}
	if err = prototext.Unmarshal(b, normal); err != nil {
		t.Fatal(err)
	}
	paths := c.GetIndependentAnomalies().GetAlphabetConfigPaths()
	for i, path := range paths {
		paths[i] = filepath.Join(root, path)
	}
	c.GetIndependentAnomalies().SetAlphabetConfigPaths(paths)
	write := c.GetIndependentAnomalies().GetPreferredTemplates()[0]
	normalByID := map[string]*genpb.MarkovNode{}
	for _, node := range normal.GetMarkovSampling().GetNodes() {
		normalByID[node.GetId()] = node
	}
	normalProbability := map[string]float64{}
	for _, node := range normal.GetMarkovSampling().GetNodes() {
		var mass, total float64
		for _, edge := range node.GetEdges() {
			total += edge.GetWeight()
			if normalByID[edge.GetDestinationId()].GetTemplate().GetNormalizedQueryTemplate() == write {
				mass += edge.GetWeight()
			}
		}
		normalProbability[node.GetTemplate().GetNormalizedQueryTemplate()] = mass / total
	}
	for seed := int64(0); seed < 20; seed++ {
		graph, err := independentAnomalyGraph(normal, c.GetIndependentAnomalies(), seed)
		if err != nil {
			t.Fatal(err)
		}
		byID := map[string]*genpb.MarkovNode{}
		for _, node := range graph.GetMarkovSampling().GetNodes() {
			byID[node.GetId()] = node
		}
		for _, node := range graph.GetMarkovSampling().GetNodes() {
			var mass, total float64
			for _, edge := range node.GetEdges() {
				total += edge.GetWeight()
				if byID[edge.GetDestinationId()].GetTemplate().GetNormalizedQueryTemplate() == write {
					mass += edge.GetWeight()
				}
			}
			if math.Abs(total-1) > 1e-12 || math.Abs(mass-.9) > 1e-12 {
				t.Fatal("each row must reserve 90% probability for writes")
			}
			if mass-normalProbability[node.GetTemplate().GetNormalizedQueryTemplate()] < .55-1e-12 {
				t.Fatal("write bias must be substantially different from the normal graph")
			}
		}
		var startMass float64
		for _, start := range graph.GetMarkovSampling().GetStart().GetDistribution().GetStarts() {
			if byID[start.GetNodeId()].GetTemplate().GetNormalizedQueryTemplate() == write {
				startMass += start.GetWeight()
			}
		}
		if math.Abs(startMass-.9) > 1e-12 {
			t.Fatal("start distribution must also be write-heavy")
		}
	}
}

func TestPreferredProbabilityValidation(t *testing.T) {
	for _, p := range []float64{0, 1, -1, math.NaN(), math.Inf(1)} {
		c := &clientpb.MarkovExperimentConfig{}
		c.SetValidationActions(200000)
		a := &clientpb.IndependentAnomalyConfig{}
		a.SetPreferredTemplates([]string{"A"})
		a.SetPreferredProbability(p)
		c.SetIndependentAnomalies(a)
		if validateIndependentAnomalies(c) == nil {
			t.Fatalf("accepted invalid probability %v", p)
		}
	}
}

func TestConfigurableAnomalyProportion(t *testing.T) {
	for _, tc := range []struct {
		name       string
		proportion *float64
		want       int64
		chunks     int
	}{
		{"default", nil, 10000, 334},
		{"one percent", proto.Float64(.01), 10000, 334},
		{"tenth percent", proto.Float64(.001), 1000, 34},
		{"none", proto.Float64(0), 0, 0},
		{"all", proto.Float64(1), 1000000, 33334},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &clientpb.MarkovExperimentConfig{}
			c.SetValidationActions(1000000)
			a := &clientpb.IndependentAnomalyConfig{}
			c.SetIndependentAnomalies(a)
			if tc.proportion != nil {
				a.SetAnomalyProportion(*tc.proportion)
			}
			if err := validateIndependentAnomalies(c); err != nil {
				t.Fatal(err)
			}
			budget, err := independentAnomalyBudget(c)
			if err != nil || budget != tc.want {
				t.Fatalf("budget=%d err=%v", budget, err)
			}
			schedule := randomAnomalyScheduleForBudget(c.GetValidationActions(), 30, 44, budget)
			if len(schedule) != tc.chunks {
				t.Fatalf("got %d chunks, want %d", len(schedule), tc.chunks)
			}
			var used, end int64
			for _, chunk := range schedule {
				if chunk.Start < end || chunk.Start+chunk.Length > c.GetValidationActions() {
					t.Fatal("invalid placement")
				}
				used += chunk.Length
				end = chunk.Start + chunk.Length
			}
			if used != tc.want {
				t.Fatalf("scheduled %d anomalous actions, want %d", used, tc.want)
			}
			b, err := prototext.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			saved := &clientpb.MarkovExperimentConfig{}
			if err := prototext.Unmarshal(b, saved); err != nil {
				t.Fatal(err)
			}
			got, err := independentAnomalyBudget(saved)
			if err != nil || got != tc.want {
				t.Fatal("saved config lost proportion")
			}
		})
	}
	for _, p := range []float64{-1, 1.1, math.NaN(), math.Inf(1), .0000001} {
		c := &clientpb.MarkovExperimentConfig{}
		c.SetValidationActions(1000000)
		a := &clientpb.IndependentAnomalyConfig{}
		a.SetAnomalyProportion(p)
		c.SetIndependentAnomalies(a)
		if validateIndependentAnomalies(c) == nil {
			t.Fatalf("accepted invalid or fractional-action proportion %g", p)
		}
	}
}

func TestBaseProfileAnomaliesUseTheirOwnCompleteAlphabet(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"standard_user", "maintenance_user", "service_usage", "analytics", "batch_etl", "read_replica", "bursty_api", "noisy_client", "oltp_app"} {
		t.Run(profile, func(t *testing.T) {
			c, err := readExperiment(filepath.Join(root, "v2/client/configs", profile+".textproto"))
			if err != nil {
				t.Fatal(err)
			}
			a := c.GetIndependentAnomalies()
			if a == nil || len(a.GetAlphabetConfigPaths()) != 0 {
				t.Fatal("base-profile anomalies must inherit the normal alphabet")
			}
			b, err := os.ReadFile(filepath.Join(root, c.GetGeneratorConfigPath()))
			if err != nil {
				t.Fatal(err)
			}
			normal := &genpb.QueryTemplateConfigs{}
			if err := prototext.Unmarshal(b, normal); err != nil {
				t.Fatal(err)
			}
			before := proto.Clone(normal)
			expected := map[string]bool{}
			expectedWrites := map[string]bool{}
			normalByID := map[string]string{}
			normalRows := map[string]map[string]float64{}
			for _, n := range normal.GetMarkovSampling().GetNodes() {
				action := n.GetTemplate().GetNormalizedQueryTemplate()
				expected[action] = true
				normalByID[n.GetId()] = action
				switch strings.Fields(action)[0] {
				case "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP", "VACUUM", "TRUNCATE", "REINDEX":
					expectedWrites[action] = true
				}

			}
			for _, n := range normal.GetMarkovSampling().GetNodes() {
				row := map[string]float64{}
				sum := 0.0
				for _, e := range n.GetEdges() {
					sum += e.GetWeight()
				}
				for _, e := range n.GetEdges() {
					row[normalByID[e.GetDestinationId()]] = e.GetWeight() / sum
				}
				normalRows[n.GetTemplate().GetNormalizedQueryTemplate()] = row
			}
			if len(expectedWrites) > 0 && len(a.GetPreferredTemplates()) == 0 {
				t.Fatal("write-capable profiles must prefer at least one familiar operation")
			}
			preferredTemplates := map[string]bool{}
			for _, action := range a.GetPreferredTemplates() {
				if !expectedWrites[action] {
					t.Fatalf("unexpected preferred action %q", action)
				}
				preferredTemplates[action] = true
			}
			focus := map[string]string{"standard_user": "UPDATE", "maintenance_user": "ALTER", "service_usage": "UPDATE", "batch_etl": "UPDATE"}[profile]
			if focus != "" && (len(a.GetPreferredTemplates()) != 1 || common.ActionType(a.GetPreferredTemplates()[0]) != focus || a.GetPreferredProbability() != .9) {
				t.Fatal("grid profiles must concentrate 90% on one familiar action type")
			}
			if len(expectedWrites) == 0 && a.HasPreferredProbability() {
				t.Fatal("read-only profile must use independent random rows")
			}
			for _, seed := range []int64{42, 142, 242} {
				graph, err := independentAnomalyGraph(normal, a, seed)
				if err != nil {
					t.Fatal(err)
				}
				nodes := graph.GetMarkovSampling().GetNodes()
				if len(nodes) != len(expected) {
					t.Fatal("anomaly graph dropped profile actions")
				}
				byID := map[string]string{}
				for _, n := range nodes {
					action := n.GetTemplate().GetNormalizedQueryTemplate()
					if !expected[action] {
						t.Fatalf("foreign action %q", action)
					}
					byID[n.GetId()] = action
				}
				changed := false
				for _, n := range nodes {
					if len(n.GetEdges()) != len(expected) {
						t.Fatal("every profile action must be reachable from every action")
					}
					sum, preferred := 0.0, 0.0
					for _, e := range n.GetEdges() {
						action := byID[e.GetDestinationId()]
						sum += e.GetWeight()
						if preferredTemplates[action] {
							preferred += e.GetWeight()
						}
						if math.Abs(e.GetWeight()-normalRows[n.GetTemplate().GetNormalizedQueryTemplate()][action]) > 1e-9 {
							changed = true
						}
					}
					if math.Abs(sum-1) > 1e-12 {
						t.Fatal("non-normalized anomaly transitions")
					}
					if len(expectedWrites) > 0 && math.Abs(preferred-.9) > 1e-12 {
						t.Fatal("wrong profile-specific preferred probability")
					}
				}
				if !changed {
					t.Fatal("anomaly graph copied the normal transition weights")
				}
			}
			if !proto.Equal(normal, before) {
				t.Fatal("building anomalies changed the normal training graph")
			}
		})
	}
}
