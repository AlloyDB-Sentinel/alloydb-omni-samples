package common

import (
	"testing"
	"time"
)

func TestNewSlidingCountersRejectInvalidDuration(t *testing.T) {
	for _, duration := range []time.Duration{0, -time.Minute, time.Microsecond} {
		if _, err := NewSlidingEventCounter(duration); err == nil {
			t.Errorf("NewSlidingEventCounter(%v) error = nil, want error", duration)
		}
		if _, err := NewSlidingDistinctCounter(duration); err == nil {
			t.Errorf("NewSlidingDistinctCounter(%v) error = nil, want error", duration)
		}
	}
}

func TestSlidingEventCounterAdd(t *testing.T) {
	counter, err := NewSlidingEventCounter(10 * time.Millisecond)
	if err != nil {
		t.Fatalf("NewSlidingEventCounter() error = %v", err)
	}
	steps := []struct {
		key         string
		timestampMs int64
		want        int64
	}{
		{"10.0.0.1", 100, 1},
		{"10.0.0.1", 105, 2},
		{"10.0.0.1", 105, 3}, // Equal timestamps are allowed.
		{"10.0.0.2", 106, 1}, // Keys are counted separately.
		{"10.0.0.1", 110, 3}, // Window is (100, 110], so the event at 100 has expired.
		{"10.0.0.1", 115, 2}, // Window is (105, 115], so both events at 105 have expired.
		{"10.0.0.1", 200, 1}, // Everything older has expired.
		{"10.0.0.2", 200, 1},
	}
	for i, step := range steps {
		got, err := counter.Add(step.key, step.timestampMs)
		if err != nil {
			t.Fatalf("step %d: Add(%q, %d) error = %v", i, step.key, step.timestampMs, err)
		}
		if got != step.want {
			t.Errorf("step %d: Add(%q, %d) = %d, want %d", i, step.key, step.timestampMs, got, step.want)
		}
	}
}

func TestSlidingEventCounterRejectsOutOfOrderEvents(t *testing.T) {
	counter, err := NewSlidingEventCounter(time.Minute)
	if err != nil {
		t.Fatalf("NewSlidingEventCounter() error = %v", err)
	}
	if _, err := counter.Add("10.0.0.1", 200); err != nil {
		t.Fatalf("Add() error = %v", err)
	}
	if _, err := counter.Add("10.0.0.1", 199); err == nil {
		t.Errorf("Add() error = nil, want error for an earlier timestamp on the same key")
	}
	// A rejected event leaves the window unchanged.
	if got, err := counter.Add("10.0.0.1", 201); err != nil || got != 2 {
		t.Errorf("Add() = %d, %v, want 2, nil", got, err)
	}
	// Another key has its own order.
	if got, err := counter.Add("10.0.0.2", 50); err != nil || got != 1 {
		t.Errorf("Add() for another key = %d, %v, want 1, nil", got, err)
	}
}

func TestSlidingEventCounterLongRunStaysAccurate(t *testing.T) {
	// One event per millisecond for 100,000 ms with a 1,000 ms window.
	counter, err := NewSlidingEventCounter(1000 * time.Millisecond)
	if err != nil {
		t.Fatalf("NewSlidingEventCounter() error = %v", err)
	}
	var got int64
	for timestampMs := int64(1); timestampMs <= 100_000; timestampMs++ {
		if got, err = counter.Add("", timestampMs); err != nil {
			t.Fatalf("Add() error = %v", err)
		}
	}
	if got != 1000 {
		t.Errorf("final count = %d, want 1000", got)
	}
	if retained := cap(counter.timestampsByKey[""]); retained > 4000 {
		t.Errorf("counter retains capacity for %d timestamps, want old ones released", retained)
	}
}

func TestSlidingDistinctCounterAdd(t *testing.T) {
	counter, err := NewSlidingDistinctCounter(10 * time.Millisecond)
	if err != nil {
		t.Fatalf("NewSlidingDistinctCounter() error = %v", err)
	}
	steps := []struct {
		key         string
		value       string
		timestampMs int64
		want        int64
	}{
		{"198.51.100.77", "alice", 100, 1},
		{"198.51.100.77", "alice", 101, 1}, // Repeating a value does not add to the count.
		{"198.51.100.77", "root", 102, 2},
		{"198.51.100.77", "admin", 103, 3},
		{"10.20.0.11", "alice", 103, 1},   // Keys are counted separately.
		{"198.51.100.77", "test", 111, 3}, // Window is (101, 111]: both alice entries have expired.
		{"198.51.100.77", "root", 112, 3}, // root at 102 expired, but root is back at 112.
		{"198.51.100.77", "test", 200, 1},
	}
	for i, step := range steps {
		got, err := counter.Add(step.key, step.value, step.timestampMs)
		if err != nil {
			t.Fatalf("step %d: Add(%q, %q, %d) error = %v", i, step.key, step.value, step.timestampMs, err)
		}
		if got != step.want {
			t.Errorf("step %d: Add(%q, %q, %d) = %d, want %d", i, step.key, step.value, step.timestampMs, got, step.want)
		}
	}
}

func TestSlidingDistinctCounterRejectsOutOfOrderEvents(t *testing.T) {
	counter, err := NewSlidingDistinctCounter(time.Minute)
	if err != nil {
		t.Fatalf("NewSlidingDistinctCounter() error = %v", err)
	}
	if _, err := counter.Add("10.0.0.1", "alice", 200); err != nil {
		t.Fatalf("Add() error = %v", err)
	}
	if _, err := counter.Add("10.0.0.1", "bob", 199); err == nil {
		t.Errorf("Add() error = nil, want error for an earlier timestamp on the same key")
	}
	if got, err := counter.Add("10.0.0.1", "carol", 201); err != nil || got != 2 {
		t.Errorf("Add() = %d, %v, want 2 (bob was rejected), nil", got, err)
	}
}
