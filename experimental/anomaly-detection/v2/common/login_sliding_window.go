package common

import (
	"fmt"
	"sort"
	"time"
)

// SlidingEventCounter counts events per key, e.g. failed logins per client address, over a trailing
// time window. Use the empty key to count across the whole database.
// Create separate instances for training and prediction to keep their state apart.
type SlidingEventCounter struct {
	durationMs      int64
	timestampsByKey map[string][]int64
}

// NewSlidingEventCounter creates an empty counter with millisecond timestamp precision.
func NewSlidingEventCounter(duration time.Duration) (*SlidingEventCounter, error) {
	if duration < time.Millisecond {
		return nil, fmt.Errorf("%w: window duration must be at least 1 millisecond", ErrInvalidArgument)
	}
	return &SlidingEventCounter{
		durationMs:      duration.Milliseconds(),
		timestampsByKey: make(map[string][]int64),
	}, nil
}

// Add records one event and returns the key's event count in (timestamp - duration, timestamp],
// including this event. Events must arrive in timestamp order per key; equal timestamps are allowed.
// Counts include partial windows at startup. Add does not support concurrent calls.
func (c *SlidingEventCounter) Add(key string, timestampMs int64) (int64, error) {
	timestampsMs := c.timestampsByKey[key]
	if len(timestampsMs) > 0 && timestampMs < timestampsMs[len(timestampsMs)-1] {
		return 0, fmt.Errorf("%w: timestamp %d precedes the last event %d for key %q", ErrInvalidArgument, timestampMs, timestampsMs[len(timestampsMs)-1], key)
	}

	cutoffMs := timestampMs - c.durationMs
	expiredCount := 0
	for expiredCount < len(timestampsMs) && timestampsMs[expiredCount] <= cutoffMs {
		expiredCount++
	}
	timestampsMs = timestampsMs[expiredCount:]
	// Copy into a fresh slice once the dropped prefix dominates, so memory does not grow without bound.
	if expiredCount > 0 && len(timestampsMs) < cap(timestampsMs)/2 {
		timestampsMs = append([]int64(nil), timestampsMs...)
	}
	timestampsMs = append(timestampsMs, timestampMs)
	c.timestampsByKey[key] = timestampsMs
	return int64(len(timestampsMs)), nil
}

// CountAt returns the key's event count in (timestamp - duration, timestamp] without recording an event.
// It reads only, so it never fails on an earlier timestamp.
func (c *SlidingEventCounter) CountAt(key string, timestampMs int64) int64 {
	// Timestamps are kept in order, so both window edges can be found by binary search.
	timestampsMs := c.timestampsByKey[key]
	cutoffMs := timestampMs - c.durationMs
	firstInWindow := sort.Search(len(timestampsMs), func(i int) bool { return timestampsMs[i] > cutoffMs })
	firstAfterWindow := sort.Search(len(timestampsMs), func(i int) bool { return timestampsMs[i] > timestampMs })
	return int64(max(firstAfterWindow-firstInWindow, 0))
}

// SlidingDistinctCounter counts distinct values per key, e.g. distinct usernames tried from one client
// address, over a trailing time window.
// Create separate instances for training and prediction to keep their state apart.
type SlidingDistinctCounter struct {
	durationMs   int64
	windowsByKey map[string]*distinctValueWindow
}

type timestampedValue struct {
	timestampMs int64
	value       string
}

// distinctValueWindow holds one key's values inside the window and how often each appears.
type distinctValueWindow struct {
	entries       []timestampedValue
	countsByValue map[string]int
}

// NewSlidingDistinctCounter creates an empty counter with millisecond timestamp precision.
func NewSlidingDistinctCounter(duration time.Duration) (*SlidingDistinctCounter, error) {
	if duration < time.Millisecond {
		return nil, fmt.Errorf("%w: window duration must be at least 1 millisecond", ErrInvalidArgument)
	}
	return &SlidingDistinctCounter{
		durationMs:   duration.Milliseconds(),
		windowsByKey: make(map[string]*distinctValueWindow),
	}, nil
}

// Add records one value and returns the number of distinct values for the key in
// (timestamp - duration, timestamp], including this one. Events must arrive in timestamp order per key;
// equal timestamps are allowed. Add does not support concurrent calls.
func (c *SlidingDistinctCounter) Add(key, value string, timestampMs int64) (int64, error) {
	window := c.windowsByKey[key]
	if window == nil {
		window = &distinctValueWindow{countsByValue: make(map[string]int)}
		c.windowsByKey[key] = window
	}
	if len(window.entries) > 0 && timestampMs < window.entries[len(window.entries)-1].timestampMs {
		return 0, fmt.Errorf("%w: timestamp %d precedes the last event %d for key %q", ErrInvalidArgument, timestampMs, window.entries[len(window.entries)-1].timestampMs, key)
	}

	cutoffMs := timestampMs - c.durationMs
	expiredCount := 0
	for expiredCount < len(window.entries) && window.entries[expiredCount].timestampMs <= cutoffMs {
		expiredValue := window.entries[expiredCount].value
		window.countsByValue[expiredValue]--
		if window.countsByValue[expiredValue] == 0 {
			delete(window.countsByValue, expiredValue)
		}
		expiredCount++
	}
	window.entries = window.entries[expiredCount:]
	if expiredCount > 0 && len(window.entries) < cap(window.entries)/2 {
		window.entries = append([]timestampedValue(nil), window.entries...)
	}
	window.entries = append(window.entries, timestampedValue{timestampMs: timestampMs, value: value})
	window.countsByValue[value]++
	return int64(len(window.countsByValue)), nil
}

// CountAt returns the number of distinct values for the key in (timestamp - duration, timestamp] without
// recording a value. It reads only, so it never fails on an earlier timestamp.
func (c *SlidingDistinctCounter) CountAt(key string, timestampMs int64) int64 {
	window := c.windowsByKey[key]
	if window == nil {
		return 0
	}
	cutoffMs := timestampMs - c.durationMs
	valuesInWindow := make(map[string]bool)
	for _, entry := range window.entries {
		if entry.timestampMs > cutoffMs && entry.timestampMs <= timestampMs {
			valuesInWindow[entry.value] = true
		}
	}
	return int64(len(valuesInWindow))
}
