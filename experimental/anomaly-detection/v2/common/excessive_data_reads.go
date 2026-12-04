package common

import (
	"fmt"
	"time"

	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	ExcessiveDataReadsShortWindow = 15 * time.Minute
	ExcessiveDataReadsLongWindow  = 4 * time.Hour
	ExcessiveDataReadsWeeklyHours = 7 * 24
)

// ExcessiveDataReadsWindowSizes returns the configured durations or the defaults used by older models.
func ExcessiveDataReadsWindowSizes(config *modelpb.ExcessiveDataReadsTrainingConfig) (time.Duration, time.Duration, error) {
	short, err := readWindowDuration(config.GetShortWindowDuration(), ExcessiveDataReadsShortWindow)
	if err != nil {
		return 0, 0, fmt.Errorf("short_window_duration: %w", err)
	}
	long, err := readWindowDuration(config.GetLongWindowDuration(), ExcessiveDataReadsLongWindow)
	if err != nil {
		return 0, 0, fmt.Errorf("long_window_duration: %w", err)
	}
	if short >= long {
		return 0, 0, fmt.Errorf("%w: short_window_duration must be less than long_window_duration", ErrInvalidArgument)
	}
	return short, long, nil
}

func readWindowDuration(configured *durationpb.Duration, defaultDuration time.Duration) (time.Duration, error) {
	if configured == nil {
		return defaultDuration, nil
	}
	duration := configured.AsDuration()
	if configured.CheckValid() != nil || duration < time.Millisecond || duration%time.Millisecond != 0 {
		return 0, fmt.Errorf("%w: window duration must be a positive number of whole milliseconds within Go's duration range", ErrInvalidArgument)
	}
	return duration, nil
}

// ExcessiveDataReadsKey identifies an hourly baseline across all query templates.
type ExcessiveDataReadsKey struct {
	DbName     string
	DbUser     string
	HourOfWeek int32
}

// ExcessiveDataReadsHourOfWeek returns the UTC hour of the week, starting at Monday 00:00.
func ExcessiveDataReadsHourOfWeek(timestampMs int64) int32 {
	t := time.UnixMilli(timestampMs).UTC()
	return int32((int(t.Weekday())+6)%7*24 + t.Hour())
}
