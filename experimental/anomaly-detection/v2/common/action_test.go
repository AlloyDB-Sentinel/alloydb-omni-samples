package common

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestActionType(t *testing.T) {
	for _, tc := range []struct{ query, want string }{
		{"DELETE FROM sessions WHERE id = %v", "DELETE"},
		{"delete from orders where customer_id = %v", "DELETE"},
		{"DELETE/* comment */FROM orders", "DELETE"},
		{"-- comment\rdelete from orders", "DELETE"},
		{" \n-- DELETE\n /* nested /* SELECT */ comment */ update t set x = 1", "UPDATE"},
		{"SELECT 1", "SELECT"},
		{"; SELECT 1;", "SELECT"},
		{"((SELECT 1))", "SELECT"},
		{"/* lead */; WITH c AS (SELECT 1) DELETE FROM orders", "DELETE"},
		{"SELECT * FROM documents WHERE owner_id = %v", "SELECT"},
		{"SELECT(1)", "SELECT"},
		{"INSERT INTO orders VALUES (%v)", "INSERT"},
		{"CREATE INDEX idx ON orders (id)", "CREATE"},
		{"CREATE TABLE orders (id int)", "CREATE"},
		{"ALTER TABLE orders ADD COLUMN x int", "ALTER"},
		{"DROP TABLE orders", "DROP"},
		{"VACUUM ANALYZE orders", "VACUUM"},
		{"TRUNCATE orders", "TRUNCATE"},
		{"GRANT SELECT ON orders TO user1", "GRANT"},
		{"WITH c AS (SELECT id FROM orders) DELETE FROM orders WHERE id IN (SELECT id FROM c)", "DELETE"},
		{"WITH RECURSIVE c AS (SELECT 1 UNION ALL SELECT 2) SELECT * FROM c", "SELECT"},
		{"WITH \"DELETE\" AS (SELECT ') UPDATE') INSERT INTO t SELECT * FROM \"DELETE\"", "INSERT"},
		{"WITH c AS (SELECT $$ ) DELETE $$), d AS (SELECT $tag$ ) UPDATE $tag$) UPDATE t SET x=1", "UPDATE"},
		{`WITH c AS (SELECT E'\') DELETE') UPDATE t SET x=1`, "UPDATE"},
		{"EXPLAIN DELETE FROM orders", "EXPLAIN"},
		{"DELETE", "DELETE"},
		{"A|B", "A|B"},
		{"a\x00b", "A\x00B"},
		{"", ""},
		{" \t\n", ""},
		{"/* only a comment */", ""},
	} {
		t.Run(tc.query, func(t *testing.T) {
			got := ActionType(tc.query)
			if got != tc.want {
				t.Fatalf("ActionType(%q) = %q, want %q", tc.query, got, tc.want)
			}
			if ActionType(got) != got {
				t.Fatalf("tokenization is not idempotent for %q", got)
			}
		})
	}
}

func TestParseActionTypeTemplatesAndErrors(t *testing.T) {
	for _, tc := range []struct{ query, want string }{
		{"CREATE INDEX idx_%v ON orders (customer_id)", "CREATE"},
		{"ALTER TABLE orders ADD COLUMN flag_%v boolean", "ALTER"},
		{"VACUUM ANALYZE %v", "VACUUM"},
		{"SELECT 5 %value FROM t", "SELECT"},
		{"WITH c AS (SELECT 1) DELETE FROM orders WHERE id=%v", "DELETE"},
		{"SELECT '%v'", "SELECT"},
		{"-- comment\nDELETE", ""},
	} {
		got, err := ParseActionType(tc.query)
		if tc.want == "" {
			if err == nil {
				t.Fatalf("accepted incomplete SQL %q", tc.query)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("ParseActionType(%q)=(%q,%v), want %q", tc.query, got, err, tc.want)
		}
	}
	for _, q := range []string{"DELETE FROM", "SELECT 1; DELETE FROM orders", "/* unterminated", "SELECT ("} {
		if _, err := ParseActionType(q); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("%q: expected invalid argument, got %v", q, err)
		}
	}
}

func TestActionCacheConcurrentAndBounded(t *testing.T) {
	var workers sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			for i := 0; i < 600; i++ {
				q := fmt.Sprintf("SELECT %d /* worker %d */", i, worker)
				if got, err := ParseActionType(q); err != nil || got != "SELECT" {
					t.Errorf("classification: %q %v", got, err)
					return
				}
			}
		}(worker)
	}
	workers.Wait()
	oversized := "SELECT 1 /*" + strings.Repeat("x", maxCachedActionQueryBytes) + "*/"
	if _, err := ParseActionType(oversized); err != nil {
		t.Fatal(err)
	}
	actionCache.RLock()
	defer actionCache.RUnlock()
	if len(actionCache.tokens) > actionCacheCapacity {
		t.Fatalf("unbounded cache: %d", len(actionCache.tokens))
	}
	if _, ok := actionCache.tokens[oversized]; ok {
		t.Fatal("cached oversized SQL")
	}
}
