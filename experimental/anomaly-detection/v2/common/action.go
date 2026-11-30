package common

import "strings"

// ActionType is the n-gram alphabet: the uppercase SQL command, independent of
// table, columns, predicates, and values. Already-tokenized inputs are accepted.
// WITH uses the outer command, not commands inside its CTE bodies. EXPLAIN stays
// EXPLAIN; CREATE/ALTER/DROP are not split into object subtypes.
// Inputs represent one statement/action, as in the audit-log entry contract.
func ActionType(query string) string {
	i := 0
	first := nextActionWord(query, &i)
	if first != "WITH" {
		return first
	}
	depth := 0
	for i < len(query) {
		word := nextActionWord(query, &i)
		switch word {
		case "(":
			depth++
		case ")":
			depth--
		case "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE":
			if depth == 0 {
				return word
			}
		case ";":
			return "WITH"
		}
	}
	return "WITH"
}

// Skip comments and quoted material so neither can introduce a command or
// change parenthesis depth. Dollar quoting covers PostgreSQL CTE expressions.
func nextActionWord(query string, i *int) string {
	for *i < len(query) {
		rest := query[*i:]
		switch {
		case strings.HasPrefix(rest, "--"):
			if end := strings.IndexAny(rest, "\r\n"); end >= 0 {
				*i += end + 1
			} else {
				*i = len(query)
			}
		case strings.HasPrefix(rest, "/*"):
			*i += 2
			depth := 1
			for *i < len(query) && depth > 0 {
				switch {
				case strings.HasPrefix(query[*i:], "/*"):
					depth++
					*i += 2
				case strings.HasPrefix(query[*i:], "*/"):
					depth--
					*i += 2
				default:
					*i += 1
				}
			}
		case rest[0] == '\'' || rest[0] == '"':
			quote := rest[0]
			escaped := quote == '\'' && *i > 0 && (query[*i-1] == 'E' || query[*i-1] == 'e')
			*i += 1
			for *i < len(query) {
				c := query[*i]
				*i += 1
				if escaped && c == '\\' && *i < len(query) {
					*i += 1
					continue
				}
				if c == quote {
					if *i < len(query) && query[*i] == quote {
						*i += 1
					} else {
						break
					}
				}
			}
		case rest[0] == '$':
			end := strings.IndexByte(rest[1:], '$')
			if end >= 0 && !strings.ContainsAny(rest[1:end+1], " \t\r\n()'\"") {
				tag := rest[:end+2]
				if close := strings.Index(rest[len(tag):], tag); close >= 0 {
					*i += len(tag)*2 + close
					continue
				}
			}
			*i += 1
		case strings.ContainsRune(" \t\r\n\f\v", rune(rest[0])):
			*i += 1
		case strings.ContainsRune("();,", rune(rest[0])):
			*i += 1
			return rest[:1]
		default:
			start := *i
			for *i < len(query) && !strings.ContainsRune(" \t\r\n\f\v();,'\"", rune(query[*i])) && !strings.HasPrefix(query[*i:], "/*") && !strings.HasPrefix(query[*i:], "--") {
				*i += 1
			}
			return strings.ToUpper(query[start:*i])
		}
	}
	return ""
}
