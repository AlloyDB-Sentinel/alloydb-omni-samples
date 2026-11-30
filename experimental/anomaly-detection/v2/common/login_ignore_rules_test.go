package common

import "testing"

func TestLoginIgnoreRulesIsIgnored(t *testing.T) {
	rules, err := NewLoginIgnoreRules([]string{"alloydbadmin"}, []string{"127.0.0.0/8", "::1/128"})
	if err != nil {
		t.Fatalf("NewLoginIgnoreRules() error = %v", err)
	}
	tests := []struct {
		name          string
		clientAddress string
		dbUser        string
		want          bool
	}{
		{name: "ignored_user", clientAddress: "10.20.0.11", dbUser: "alloydbadmin", want: true},
		{name: "ignored_ipv4_range", clientAddress: "127.0.0.1", dbUser: "alice", want: true},
		{name: "ignored_ipv6_address", clientAddress: "::1", dbUser: "alice", want: true},
		{name: "ipv4_mapped_ipv6_in_ignored_range", clientAddress: "::ffff:127.0.0.1", dbUser: "alice", want: true},
		{name: "normal_login", clientAddress: "10.20.0.11", dbUser: "alice", want: false},
		{name: "dropped_connection_without_user", clientAddress: "203.0.113.9", want: false},
		{name: "unparseable_address", clientAddress: "[local]", dbUser: "alice", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := newLoginEvent(1000, test.clientAddress, test.dbUser, authorizedOutcome)
			if got := rules.IsIgnored(event); got != test.want {
				t.Errorf("IsIgnored() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestNewLoginIgnoreRulesRejectsInvalidRange(t *testing.T) {
	if _, err := NewLoginIgnoreRules(nil, []string{"not-a-range"}); err == nil {
		t.Errorf("NewLoginIgnoreRules() error = nil, want error")
	}
}
