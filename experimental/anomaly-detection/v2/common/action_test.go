package common

import "testing"

func TestActionType(t *testing.T) {
	for _, tc := range []struct{ query, want string }{
		{"DELETE FROM sessions WHERE id = %v", "DELETE"},
		{"delete from orders where customer_id = %v", "DELETE"},
		{"DELETE/* comment */FROM orders", "DELETE"},
		{"-- comment\rdelete from orders", "DELETE"},
		{" \n-- DELETE\n /* nested /* SELECT */ comment */ update t set x = 1", "UPDATE"},
		{"SELECT 1", "SELECT"},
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
