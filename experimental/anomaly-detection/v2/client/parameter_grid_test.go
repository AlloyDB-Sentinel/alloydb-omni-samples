package main

import (
	"bytes"
	"context"
	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	scorer "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/prediction_service/service"
	trainer "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/training_service/service"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gridFixture(t *testing.T) *modelpb.Model {
	t.Helper()
	a, err := trainer.NewNGramHistogramTrainer(7, 8)
	if err != nil {
		t.Fatal(err)
	}
	b, err := trainer.NewNGramHistogramTrainer(3, 8)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 64; i++ {
		s := []string{"A", "B", "C", "A", "A", "B", "C"}[i%7]
		f := common.ExtractedLogFeatures{QueryTemplate: s}
		a.Count(f)
		b.Count(f)
	}
	model := a.BuildModel()
	prefix, err := gridModelOrder(model, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(prefix.GetNgramHistogram().GetModelData(), b.BuildModel().GetNgramHistogram().GetModelData()) {
		t.Fatal("reused statistics differ from independent training")
	}
	if model.GetNgramHistogram().GetConfig().GetMaxN() != 7 {
		t.Fatal("prefix changed source model")
	}
	return model
}
func TestGridScoresMatchProductionAndRespectPrefix(t *testing.T) {
	model := gridFixture(t)
	models := map[int]*scorer.NGramWindowScorer{}
	for _, order := range []int{3, 7} {
		m, err := gridModelOrder(model, order)
		if err != nil {
			t.Fatal(err)
		}
		s, err := scorer.NewNGramWindowScorer(m)
		if err != nil {
			t.Fatal(err)
		}
		models[order] = s
	}
	var data bytes.Buffer
	for i := 0; i < 18; i++ {
		e := &modelpb.AuditLogEntry{}
		e.SetNormalizedQueryTemplate([]string{"A", "A", "D"}[i%3])
		e.SetIsGroundTruthAnomalous(i == 3 || i == 17)
		if _, err := protodelim.MarshalTo(&data, e); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "input.binproto")
	if err := os.WriteFile(path, data.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	scores, labels, anomalies, total, err := gridScoreFile(context.Background(), path, 0, 8, models, false)
	if err != nil {
		t.Fatal(err)
	}
	if total != 18 || anomalies != 2 || len(labels) != 2 || !labels[0] || labels[1] {
		t.Fatal("wrong windows, trailing labels or anomaly count")
	}
	for order, s := range models {
		r, err := s.ScoreFile(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		for i, w := range r.GetWindows() {
			if scores[order][i] != w.GetScore() {
				t.Fatal("grid scoring differs from production file scoring")
			}
		}
	}
	_, labels, _, total, err = gridScoreFile(context.Background(), path, 8, 8, models, false)
	if err != nil || total != 8 || len(labels) != 1 {
		t.Fatal("prefix limit ignored")
	}
	if _, _, _, _, err = gridScoreFile(context.Background(), path, 8, 8, models, true); err == nil {
		t.Fatal("normal calibration accepted labels")
	}
}
func TestGridStrictMetricsAndResumeIntegrity(t *testing.T) {
	m, err := gridEvaluate([]float64{3, 2, .5, .2}, []bool{true, false, true, false}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if m.TP != 1 || m.FP != 0 || m.FN != 1 || m.TN != 2 || *m.Precision != 1 || *m.Recall != .5 || *m.Accuracy != .75 {
		t.Fatal("incorrect strict-threshold metrics")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "results.csv"), []byte("data"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := gridMark(dir, "manifest", []string{"results.csv"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := gridDone(dir, "manifest"); err != nil || !ok {
		t.Fatal("could not resume intact data")
	}
	if err := os.WriteFile(filepath.Join(dir, "results.csv"), []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := gridDone(dir, "manifest"); err == nil {
		t.Fatal("silently reused changed artifact")
	}
}

func TestGridExplicitWriteAttackOverride(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	c, err := readExperiment("configs/standard_user.textproto")
	if err != nil {
		t.Fatal(err)
	}
	target := "DELETE FROM orders WHERE customer_id = %v"
	if err := gridApplyAnomalyOverride(c, options{gridAnomalyAlphabet: filepath.Join(root, "v1/client/markov_write_attack_config.textproto"), gridAnomalyPreferred: target, gridAnomalyPreferredProbability: .6}); err != nil {
		t.Fatal(err)
	}
	normal := &genpb.QueryTemplateConfigs{}
	data, err := os.ReadFile(filepath.Join(root, c.GetGeneratorConfigPath()))
	if err != nil {
		t.Fatal(err)
	}
	if err := prototext.Unmarshal(data, normal); err != nil {
		t.Fatal(err)
	}
	before := proto.Clone(normal)
	for _, seed := range []int64{42, 142, 242} {
		graph, err := independentAnomalyGraph(normal, c.GetIndependentAnomalies(), seed)
		if err != nil {
			t.Fatal(err)
		}
		nodes := graph.GetMarkovSampling().GetNodes()
		if len(nodes) != 3 {
			t.Fatal("write alphabet must have three actions")
		}
		byID := map[string]string{}
		for _, n := range nodes {
			action := n.GetTemplate().GetNormalizedQueryTemplate()
			verb := strings.Fields(action)[0]
			if verb != "INSERT" && verb != "UPDATE" && verb != "DELETE" {
				t.Fatalf("nonwrite action %q", action)
			}
			byID[n.GetId()] = action
		}
		for _, n := range nodes {
			sum, mass := 0.0, 0.0
			for _, e := range n.GetEdges() {
				sum += e.GetWeight()
				if byID[e.GetDestinationId()] == target {
					mass += e.GetWeight()
				}
			}
			if math.Abs(sum-1) > 1e-12 || math.Abs(mass-.6) > 1e-12 {
				t.Fatal("incorrect delete probability")
			}
		}
	}
	if !proto.Equal(normal, before) {
		t.Fatal("attack override changed normal profile")
	}
}
