package common

import (
	"fmt"
	"net/netip"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
)

// LoginIgnoreRules decides which connection events are left out of the login profile and of detection,
// e.g. the AlloyDB health agent. Training and detection both use it, so they skip the same events.
type LoginIgnoreRules struct {
	ignoredDbUsers      map[string]bool
	ignoredClientRanges []netip.Prefix
}

// NewLoginIgnoreRules validates the client ranges, given in CIDR form such as "127.0.0.0/8".
func NewLoginIgnoreRules(ignoredDbUsers, ignoredClientCidrs []string) (*LoginIgnoreRules, error) {
	rules := &LoginIgnoreRules{ignoredDbUsers: make(map[string]bool)}
	for _, dbUser := range ignoredDbUsers {
		rules.ignoredDbUsers[dbUser] = true
	}
	for _, cidrRange := range ignoredClientCidrs {
		prefix, err := netip.ParsePrefix(cidrRange)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid ignored_client_cidrs entry %q: %v", ErrInvalidArgument, cidrRange, err)
		}
		rules.ignoredClientRanges = append(rules.ignoredClientRanges, prefix.Masked())
	}
	return rules, nil
}

// IsIgnored reports whether an event comes from an ignored user or address.
func (r *LoginIgnoreRules) IsIgnored(event *genpb.ConnectionEvent) bool {
	if event.GetDbUser() != "" && r.ignoredDbUsers[event.GetDbUser()] {
		return true
	}
	if len(r.ignoredClientRanges) == 0 {
		return false
	}
	clientAddress, err := netip.ParseAddr(event.GetClientAddress())
	if err != nil {
		return false
	}
	for _, ignoredRange := range r.ignoredClientRanges {
		if ignoredRange.Contains(clientAddress.Unmap()) {
			return true
		}
	}
	return false
}
