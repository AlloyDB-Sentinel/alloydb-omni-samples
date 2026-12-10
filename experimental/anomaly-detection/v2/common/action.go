package common

import (
	"fmt"
	"strings"
	"sync"

	pg "github.com/pganalyze/pg_query_go/v6"
	wasm "github.com/wasilibs/go-pgquery"
)

const actionCacheCapacity = 4096
const maxCachedActionQueryBytes = 1024

var actionCache = struct {
	sync.RWMutex
	tokens map[string]string
}{tokens: make(map[string]string)}

// ActionType returns the uppercase action token, or empty for empty/invalid SQL.
// Call ParseActionType when invalid SQL must be distinguished from empty input.
func ActionType(query string) string {
	action, _ := ParseActionType(query)
	return action
}

// ParseActionType defines the n-gram alphabet independently of tables and values.
// WITH uses its outer command; EXPLAIN remains EXPLAIN. Atomic labels (including
// legacy synthetic labels) pass through. Inputs must contain at most one SQL
// statement. Go-format %v placeholders are accepted in normalized templates.
// The cache retains at most 4096 queries of at most 1024 bytes each; it is shared
// safely across training and prediction. Only successful classifications cache.
func ParseActionType(query string) (string, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return "", nil
	}
	if isActionToken(q) {
		return strings.ToUpper(q), nil
	}
	actionCache.RLock()
	action, ok := actionCache.tokens[q]
	actionCache.RUnlock()
	if ok {
		return action, nil
	}
	action, err := parseActionType(q)
	if err != nil {
		return "", fmt.Errorf("%w: cannot classify SQL action: %v", ErrInvalidArgument, err)
	}
	if len(q) <= maxCachedActionQueryBytes {
		actionCache.Lock()
		if len(actionCache.tokens) >= actionCacheCapacity {
			clear(actionCache.tokens)
		}
		actionCache.tokens[strings.Clone(q)] = action
		actionCache.Unlock()
	}
	return action, nil
}

func isActionToken(q string) bool {
	if q == "" {
		return false
	}
	for _, c := range q {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '|' || c == '\x00') {
			return false
		}
	}
	return true
}

func parseActionType(query string) (string, error) {
	q := strings.TrimSpace(query)
	tree, err := wasm.Parse(q)
	if err != nil && strings.Contains(q, "%v") {
		q = strings.ReplaceAll(q, "%v", "__ngram_placeholder__")
		tree, err = wasm.Parse(q)
	}
	if err != nil {
		return "", err
	}
	if len(tree.GetStmts()) == 0 {
		return "", nil
	}
	if len(tree.GetStmts()) != 1 {
		return "", fmt.Errorf("expected one statement per audit action")
	}
	scan, err := wasm.Scan(q)
	if err != nil {
		return "", err
	}
	first := ""
	for _, t := range scan.GetTokens() {
		token := q[t.GetStart():t.GetEnd()]
		if token == ";" || t.GetToken() == pg.Token_SQL_COMMENT || t.GetToken() == pg.Token_C_COMMENT {
			continue
		}
		first = strings.ToUpper(token)
		break
	}
	node := tree.GetStmts()[0].GetStmt()
	if first == "(" && node.GetSelectStmt() != nil {
		return "SELECT", nil
	}
	if first != "WITH" {
		// Detach the short token from the input query before buffering/caching.
		return strings.Clone(first), nil
	}
	switch {
	case node.GetSelectStmt() != nil:
		return "SELECT", nil
	case node.GetInsertStmt() != nil:
		return "INSERT", nil
	case node.GetUpdateStmt() != nil:
		return "UPDATE", nil
	case node.GetDeleteStmt() != nil:
		return "DELETE", nil
	case node.GetMergeStmt() != nil:
		return "MERGE", nil
	default:
		return "", fmt.Errorf("unhandled outer WITH statement")
	}
}
