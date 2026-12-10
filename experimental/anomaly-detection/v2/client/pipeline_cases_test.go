package main

import (
	"fmt"
	"strings"
)

type pipelineCase struct {
	name               string
	profile            string
	seed               int
	maxN, windowLength int
	queries            [2]string
}

func (c pipelineCase) configScenario() string {
	if c.profile == "" {
		return "deterministic_known_answer"
	}
	return fmt.Sprintf("%s_seed_%d", c.profile, c.seed)
}

func pipelineCases(extended bool) []pipelineCase {
	cases := []pipelineCase{
		{name: "deterministic_known_answer"},
		{name: "sql_parser_cte_comments", queries: [2]string{
			"/* leading */ WITH c AS (SELECT ') UPDATE' AS marker) DELETE FROM sessions WHERE id=%v",
			"-- leading\nSELECT $tag$ DELETE ) $tag$",
		}},
		{name: "sql_parser_ddl_placeholders", queries: [2]string{
			"CREATE INDEX idx_%v ON orders (customer_id)",
			"ALTER TABLE products ADD COLUMN flag_%v BOOLEAN DEFAULT false",
		}},
		{name: "sql_parser_explain", queries: [2]string{"EXPLAIN DELETE FROM orders WHERE id=%v", "SELECT 1"}},
	}
	for _, profile := range []string{"standard_user", "maintenance_user", "service_usage", "analytics", "batch_etl", "read_replica", "bursty_api", "noisy_client", "oltp_app"} {
		for _, seed := range []int{42, 142, 242} {
			c := pipelineCase{profile: profile, seed: seed}
			c.name = c.configScenario()
			cases = append(cases, c)
		}
	}
	if extended {
		for _, profile := range []string{"standard_user", "maintenance_user", "service_usage", "batch_etl"} {
			for _, seed := range []int{77, 177} {
				for _, order := range []int{3, 7, 10} {
					for _, width := range []int{100, 800} {
						c := pipelineCase{profile: profile, seed: seed, maxN: order, windowLength: width}
						c.name = fmt.Sprintf("%s_order_%d_window_%d", c.configScenario(), order, width)
						cases = append(cases, c)
					}
				}
			}
		}
	}
	return cases
}

func pipelineTemplateConfig(query string) string {
	placeholders := strings.Repeat("placeholder_values { int_placeholder { min:1 max:10 } } ", strings.Count(query, "%v"))
	return fmt.Sprintf("normalized_query_template:%q %s", query, placeholders)
}

func pipelineFixedGraph(first, second string) string {
	return fmt.Sprintf(`markov_sampling {
 nodes { id:"a" template:{%s}
 completion_time:{fixed:{nanos:1000000}}
 edges:{destination_id:"a" weight:0} edges:{destination_id:"b" weight:1} }
 nodes { id:"b" template:{%s}
 completion_time:{fixed:{nanos:1000000}} edges:{destination_id:"a" weight:1} }
 start:{node_id:"a"}
}`, pipelineTemplateConfig(first), pipelineTemplateConfig(second))
}
