package common

import (
	"fmt"
	"time"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

// databaseWideKey is the counter key for signals counted across the whole database.
const databaseWideKey = ""

// LoginWindowObservation is one configured window's value right after counting an event.
type LoginWindowObservation struct {
	// Position of the window in the configs passed to NewLoginWindowTracker.
	WindowIndex int
	Value       int64
}

// LoginWindowTracker runs every configured sliding window over connection events. Training and
// detection both use it, so a window measures the same thing in both.
// Create separate instances for training and prediction to keep their state apart.
type LoginWindowTracker struct {
	trackedWindows []trackedLoginWindow
}

// trackedLoginWindow is one configured window with the counter that implements it.
// Exactly one of eventCounter and distinctCounter is set.
type trackedLoginWindow struct {
	signal          modelpb.LoginWindowSignal
	eventCounter    *SlidingEventCounter
	distinctCounter *SlidingDistinctCounter
}

// ValidateLoginWindowConfigs ensures every window names a signal, has a usable length and is not repeated.
func ValidateLoginWindowConfigs(windowConfigs []*modelpb.LoginWindowConfig) error {
	type windowKey struct {
		signal   modelpb.LoginWindowSignal
		duration time.Duration
	}
	seenWindows := make(map[windowKey]bool)
	for i, windowConfig := range windowConfigs {
		if windowConfig.GetSignal() == modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_UNSPECIFIED {
			return fmt.Errorf("%w: windows[%d]: signal must be specified", ErrInvalidArgument, i)
		}
		if _, isKnownSignal := modelpb.LoginWindowSignal_name[int32(windowConfig.GetSignal())]; !isKnownSignal {
			return fmt.Errorf("%w: windows[%d]: unknown signal %d", ErrInvalidArgument, i, windowConfig.GetSignal())
		}
		if !windowConfig.HasWindow() || windowConfig.GetWindow().CheckValid() != nil {
			return fmt.Errorf("%w: windows[%d]: window must be a valid duration", ErrInvalidArgument, i)
		}
		duration := windowConfig.GetWindow().AsDuration()
		if duration < time.Millisecond {
			return fmt.Errorf("%w: windows[%d]: window must be at least 1 millisecond, got %v", ErrInvalidArgument, i, duration)
		}
		key := windowKey{signal: windowConfig.GetSignal(), duration: duration}
		if seenWindows[key] {
			return fmt.Errorf("%w: windows[%d]: %v with window %v is listed more than once", ErrInvalidArgument, i, key.signal, duration)
		}
		seenWindows[key] = true
	}
	return nil
}

// NewLoginWindowTracker validates the window configs and creates one counter per window.
func NewLoginWindowTracker(windowConfigs []*modelpb.LoginWindowConfig) (*LoginWindowTracker, error) {
	if err := ValidateLoginWindowConfigs(windowConfigs); err != nil {
		return nil, err
	}
	tracker := &LoginWindowTracker{}
	for _, windowConfig := range windowConfigs {
		trackedWindow := trackedLoginWindow{signal: windowConfig.GetSignal()}
		var err error
		if windowConfig.GetSignal() == modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DISTINCT_USERS_PER_ADDRESS {
			trackedWindow.distinctCounter, err = NewSlidingDistinctCounter(windowConfig.GetWindow().AsDuration())
		} else {
			trackedWindow.eventCounter, err = NewSlidingEventCounter(windowConfig.GetWindow().AsDuration())
		}
		if err != nil {
			return nil, err
		}
		tracker.trackedWindows = append(tracker.trackedWindows, trackedWindow)
	}
	return tracker, nil
}

// Observe counts an event in every window whose signal includes it and returns those windows' new values.
// Windows that do not count this kind of event are left out. Events must arrive in time order.
func (t *LoginWindowTracker) Observe(event *genpb.ConnectionEvent) ([]LoginWindowObservation, error) {
	var observations []LoginWindowObservation
	for windowIndex, trackedWindow := range t.trackedWindows {
		key, isCounted := counterKeyForSignal(trackedWindow.signal, event)
		if !isCounted {
			continue
		}
		var value int64
		var err error
		if trackedWindow.distinctCounter != nil {
			value, err = trackedWindow.distinctCounter.Add(key, event.GetDbUser(), event.GetTimestampMs())
		} else {
			value, err = trackedWindow.eventCounter.Add(key, event.GetTimestampMs())
		}
		if err != nil {
			return nil, fmt.Errorf("windows[%d] (%v): %w", windowIndex, trackedWindow.signal, err)
		}
		observations = append(observations, LoginWindowObservation{WindowIndex: windowIndex, Value: value})
	}
	return observations, nil
}

// ObserveAndGetAllValues counts an event like Observe, then returns every window's value at the event's
// time, indexed like the configs. Windows that do not count this kind of event report their current
// value for the event's address (or the whole database), so a successful login still sees the failures
// that came before it.
func (t *LoginWindowTracker) ObserveAndGetAllValues(event *genpb.ConnectionEvent) ([]int64, error) {
	observations, err := t.Observe(event)
	if err != nil {
		return nil, err
	}
	values := make([]int64, len(t.trackedWindows))
	isObserved := make([]bool, len(t.trackedWindows))
	for _, observation := range observations {
		values[observation.WindowIndex] = observation.Value
		isObserved[observation.WindowIndex] = true
	}
	for windowIndex, trackedWindow := range t.trackedWindows {
		if isObserved[windowIndex] {
			continue
		}
		key := counterKeyForWindowRead(trackedWindow.signal, event)
		if trackedWindow.distinctCounter != nil {
			values[windowIndex] = trackedWindow.distinctCounter.CountAt(key, event.GetTimestampMs())
		} else {
			values[windowIndex] = trackedWindow.eventCounter.CountAt(key, event.GetTimestampMs())
		}
	}
	return values, nil
}

// counterKeyForWindowRead returns the key a window is read at for an event it may not count.
func counterKeyForWindowRead(signal modelpb.LoginWindowSignal, event *genpb.ConnectionEvent) string {
	switch signal {
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS, modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_SUCCESSFUL_LOGINS:
		return databaseWideKey
	default:
		return event.GetClientAddress()
	}
}

// counterKeyForSignal returns the counter key for an event and whether the signal counts that event at all.
func counterKeyForSignal(signal modelpb.LoginWindowSignal, event *genpb.ConnectionEvent) (string, bool) {
	outcome := event.GetOutcome()
	switch signal {
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS:
		return databaseWideKey, outcome == genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTH_FAILED
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_FAILED_LOGINS_PER_ADDRESS:
		return event.GetClientAddress(), outcome == genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTH_FAILED
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DISTINCT_USERS_PER_ADDRESS:
		// Connections dropped before authenticating never name a user.
		return event.GetClientAddress(), event.GetDbUser() != ""
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_CONNECTIONS_PER_ADDRESS:
		return event.GetClientAddress(), true
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_DROPPED_CONNECTIONS_PER_ADDRESS:
		return event.GetClientAddress(), outcome == genpb.ConnectionOutcome_CONNECTION_OUTCOME_DROPPED_BEFORE_AUTH
	case modelpb.LoginWindowSignal_LOGIN_WINDOW_SIGNAL_SUCCESSFUL_LOGINS:
		return databaseWideKey, outcome == genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTHORIZED
	default:
		return "", false
	}
}
