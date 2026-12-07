package main

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"math/rand"
	"net/netip"
)

// IPRangeSampler picks random host addresses from one IPv4 or IPv6 CIDR range,
// e.g. "129.97.134.0/24" or "2001:db8::/64".
type IPRangeSampler struct {
	prefix netip.Prefix

	// IPv4 only. Hosts are numbered from firstIPv4HostNumber, and there are ipv4HostCount of them.
	firstIPv4HostNumber uint32
	ipv4HostCount       int64

	// IPv6 only. The bits of the address that vary inside the range, split into its two 64-bit halves.
	ipv6HostMaskHigh uint64
	ipv6HostMaskLow  uint64
	// Whether the all-zero host address, the subnet-router anycast address, is excluded.
	isIPv6ZeroHostExcluded bool
}

// NewIPRangeSampler parses the CIDR range once so Sample can be called many times cheaply.
// A range with host bits set, e.g. "129.97.134.77/24", is treated as its network, "129.97.134.0/24".
func NewIPRangeSampler(cidrRange string) (*IPRangeSampler, error) {
	prefix, err := netip.ParsePrefix(cidrRange)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR range %q: %w", cidrRange, err)
	}
	if prefix.Addr().Is4In6() {
		return nil, fmt.Errorf("CIDR range %q: write IPv4-mapped ranges as plain IPv4, e.g. \"129.97.134.0/24\"", cidrRange)
	}
	prefix = prefix.Masked()
	if prefix.Addr().Is6() {
		return newIPv6RangeSampler(prefix), nil
	}

	networkAddress := prefix.Addr().As4()
	networkNumber := binary.BigEndian.Uint32(networkAddress[:])
	rangeSize := int64(1) << (32 - prefix.Bits())

	// Exclude the network and broadcast addresses, which never belong to a connecting client.
	// /31 and /32 ranges have no such addresses, so every address in them is a host.
	if prefix.Bits() <= 30 {
		return &IPRangeSampler{
			prefix:              prefix,
			firstIPv4HostNumber: networkNumber + 1,
			ipv4HostCount:       rangeSize - 2,
		}, nil
	}
	return &IPRangeSampler{
		prefix:              prefix,
		firstIPv4HostNumber: networkNumber,
		ipv4HostCount:       rangeSize,
	}, nil
}

// newIPv6RangeSampler builds a sampler for a masked IPv6 prefix.
// IPv6 has no broadcast address. The all-zero host address is the subnet-router
// anycast address (RFC 4291), so it is excluded, except in /127 and /128 ranges
// where every address is a host (RFC 6164).
func newIPv6RangeSampler(prefix netip.Prefix) *IPRangeSampler {
	hostBitCount := 128 - prefix.Bits()
	sampler := &IPRangeSampler{
		prefix:                 prefix,
		isIPv6ZeroHostExcluded: hostBitCount >= 2,
	}
	switch {
	case hostBitCount >= 64:
		sampler.ipv6HostMaskLow = ^uint64(0)
		if hostBitCount == 128 {
			sampler.ipv6HostMaskHigh = ^uint64(0)
		} else {
			sampler.ipv6HostMaskHigh = uint64(1)<<(hostBitCount-64) - 1
		}
	case hostBitCount > 0:
		sampler.ipv6HostMaskLow = uint64(1)<<hostBitCount - 1
	}
	return sampler
}

// Prefix returns the normalized CIDR range being sampled.
func (s *IPRangeSampler) Prefix() netip.Prefix {
	return s.prefix
}

// HostCount returns the number of distinct addresses Sample can return.
// It is a big.Int because an IPv6 range can hold up to 2^128 addresses.
func (s *IPRangeSampler) HostCount() *big.Int {
	if s.prefix.Addr().Is4() {
		return big.NewInt(s.ipv4HostCount)
	}
	hostCount := new(big.Int).Lsh(big.NewInt(1), uint(128-s.prefix.Bits()))
	if s.isIPv6ZeroHostExcluded {
		hostCount.Sub(hostCount, big.NewInt(1))
	}
	return hostCount
}

// Sample returns a uniformly random host address within the range.
func (s *IPRangeSampler) Sample(rng *rand.Rand) netip.Addr {
	if s.prefix.Addr().Is6() {
		return s.sampleIPv6(rng)
	}
	hostOffset := uint32(rng.Int63n(s.ipv4HostCount))
	var hostAddress [4]byte
	binary.BigEndian.PutUint32(hostAddress[:], s.firstIPv4HostNumber+hostOffset)
	return netip.AddrFrom4(hostAddress)
}

// sampleIPv6 fills the range's host bits with random bits, drawing again on the
// excluded all-zero host. That redraw happens with chance at most 1 in 4.
func (s *IPRangeSampler) sampleIPv6(rng *rand.Rand) netip.Addr {
	networkAddress := s.prefix.Addr().As16()
	networkHigh := binary.BigEndian.Uint64(networkAddress[:8])
	networkLow := binary.BigEndian.Uint64(networkAddress[8:])
	for {
		hostHigh := rng.Uint64() & s.ipv6HostMaskHigh
		hostLow := rng.Uint64() & s.ipv6HostMaskLow
		if s.isIPv6ZeroHostExcluded && hostHigh == 0 && hostLow == 0 {
			continue
		}
		var hostAddress [16]byte
		binary.BigEndian.PutUint64(hostAddress[:8], networkHigh|hostHigh)
		binary.BigEndian.PutUint64(hostAddress[8:], networkLow|hostLow)
		return netip.AddrFrom16(hostAddress)
	}
}
