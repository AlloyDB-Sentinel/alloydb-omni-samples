package service

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	"github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common"
	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

const (
	hoursPerDay         = 24
	millisecondsPerHour = int64(time.Hour / time.Millisecond)
)

// LoginProfileTrainer builds one database-wide login profile from ConnectionEvent records.
// It does not implement Trainer, because it reads connection events instead of audit logs.
type LoginProfileTrainer struct {
	config              *modelpb.LoginProfileTrainingConfig
	ignoredDbUsers      map[string]bool
	ignoredClientRanges []netip.Prefix

	seenClientAddresses map[string]*seenLoginHistory
	seenDbUsers         map[string]*seenLoginHistory

	successfulLoginsByHourOfDay [hoursPerDay]int64

	// Counts per absolute hour (timestampMs / millisecondsPerHour). Hours with no events are absent.
	countsByAbsoluteHour map[int64]*hourlyConnectionCounts

	// Distinct users that tried to log in from each address in each absolute hour.
	usersByAddressHour map[addressHourKey]map[string]bool

	// Sliding windows from config.windows, and the values each one took during training.
	windowTracker      *common.LoginWindowTracker
	windowAccumulators []windowValueAccumulator

	totalLogEntriesProcessed int64
	minTimestampMs           int64
	maxTimestampMs           int64

	// Training period [trainingStartMs, trainingEndMs) the hourly stats cover, when hasTrainingPeriod is set.
	// Otherwise they cover the first to the last event.
	hasTrainingPeriod bool
	trainingStartMs   int64
	trainingEndMs     int64
}

// seenLoginHistory tracks successful logins for one address or one user.
type seenLoginHistory struct {
	successfulLoginCount int64
	firstSeenMs          int64
	lastSeenMs           int64
}

type hourlyConnectionCounts struct {
	successfulLogins   int64
	failedLogins       int64
	droppedConnections int64
}

// windowValueAccumulator keeps a running mean, spread and maximum of one window's values (Welford's method).
type windowValueAccumulator struct {
	observationCount             int64
	mean                         float64
	runningSquaredDifferencesSum float64
	max                          int64
}

func (a *windowValueAccumulator) add(value int64) {
	a.observationCount++
	delta := float64(value) - a.mean
	a.mean += delta / float64(a.observationCount)
	a.runningSquaredDifferencesSum += delta * (float64(value) - a.mean)
	a.max = max(a.max, value)
}

// toWindowStats returns the accumulated values with the population standard deviation.
func (a windowValueAccumulator) toWindowStats(windowConfig *modelpb.LoginWindowConfig) *modelpb.LoginWindowStats {
	stats := &modelpb.LoginWindowStats{}
	stats.SetWindow(windowConfig)
	stats.SetObservationCount(a.observationCount)
	if a.observationCount > 0 {
		stats.SetMean(a.mean)
		stats.SetStdDev(math.Sqrt(a.runningSquaredDifferencesSum / float64(a.observationCount)))
		stats.SetMax(a.max)
	}
	return stats
}

type addressHourKey struct {
	clientAddress string
	absoluteHour  int64
}

// NewLoginProfileTrainer returns a LoginProfileTrainer with a validated config. A nil config ignores nothing.
func NewLoginProfileTrainer(config *modelpb.LoginProfileTrainingConfig) (*LoginProfileTrainer, error) {
	if config == nil {
		config = &modelpb.LoginProfileTrainingConfig{}
	}
	trainer := &LoginProfileTrainer{
		config:               config,
		ignoredDbUsers:       make(map[string]bool),
		seenClientAddresses:  make(map[string]*seenLoginHistory),
		seenDbUsers:          make(map[string]*seenLoginHistory),
		countsByAbsoluteHour: make(map[int64]*hourlyConnectionCounts),
		usersByAddressHour:   make(map[addressHourKey]map[string]bool),
		minTimestampMs:       math.MaxInt64,
		maxTimestampMs:       math.MinInt64,
	}
	for _, dbUser := range config.GetIgnoredDbUsers() {
		trainer.ignoredDbUsers[dbUser] = true
	}
	for _, cidrRange := range config.GetIgnoredClientCidrs() {
		prefix, err := netip.ParsePrefix(cidrRange)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid ignored_client_cidrs entry %q: %v", ErrInvalidArgument, cidrRange, err)
		}
		trainer.ignoredClientRanges = append(trainer.ignoredClientRanges, prefix.Masked())
	}
	windowTracker, err := common.NewLoginWindowTracker(config.GetWindows())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	trainer.windowTracker = windowTracker
	trainer.windowAccumulators = make([]windowValueAccumulator, len(config.GetWindows()))
	return trainer, nil
}

// SetTrainingPeriod makes the hourly stats cover every hour in [startMs, endMs), including quiet hours
// at the very start or end of training that have no events.
func (t *LoginProfileTrainer) SetTrainingPeriod(startMs, endMs int64) error {
	if endMs <= startMs {
		return fmt.Errorf("%w: training end (%d) must be after training start (%d)", ErrInvalidArgument, endMs, startMs)
	}
	t.hasTrainingPeriod = true
	t.trainingStartMs = startMs
	t.trainingEndMs = endMs
	return nil
}

// Count adds one connection event to the profile. Ignored users and addresses are skipped.
// Events must arrive in time order, because the sliding windows depend on it; an out-of-order event
// is an error and is not counted. The current method does not support concurrent calls.
func (t *LoginProfileTrainer) Count(event *genpb.ConnectionEvent) error {
	if t.isIgnored(event) {
		return nil
	}
	windowObservations, err := t.windowTracker.Observe(event)
	if err != nil {
		return err
	}
	for _, observation := range windowObservations {
		t.windowAccumulators[observation.WindowIndex].add(observation.Value)
	}

	timestampMs := event.GetTimestampMs()
	t.totalLogEntriesProcessed++
	t.minTimestampMs = min(t.minTimestampMs, timestampMs)
	t.maxTimestampMs = max(t.maxTimestampMs, timestampMs)

	absoluteHour := floorDiv(timestampMs, millisecondsPerHour)
	hourlyCounts := t.countsByAbsoluteHour[absoluteHour]
	if hourlyCounts == nil {
		hourlyCounts = &hourlyConnectionCounts{}
		t.countsByAbsoluteHour[absoluteHour] = hourlyCounts
	}

	switch event.GetOutcome() {
	case genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTHORIZED:
		hourlyCounts.successfulLogins++
		t.successfulLoginsByHourOfDay[time.UnixMilli(timestampMs).UTC().Hour()]++
		recordSuccessfulLogin(t.seenClientAddresses, event.GetClientAddress(), timestampMs)
		if event.GetDbUser() != "" {
			recordSuccessfulLogin(t.seenDbUsers, event.GetDbUser(), timestampMs)
		}
	case genpb.ConnectionOutcome_CONNECTION_OUTCOME_AUTH_FAILED:
		hourlyCounts.failedLogins++
	case genpb.ConnectionOutcome_CONNECTION_OUTCOME_DROPPED_BEFORE_AUTH:
		hourlyCounts.droppedConnections++
	}

	// Failed attempts count too, so password spraying in training raises the observed maximum.
	if event.GetDbUser() != "" {
		key := addressHourKey{clientAddress: event.GetClientAddress(), absoluteHour: absoluteHour}
		usersFromAddress := t.usersByAddressHour[key]
		if usersFromAddress == nil {
			usersFromAddress = make(map[string]bool)
			t.usersByAddressHour[key] = usersFromAddress
		}
		usersFromAddress[event.GetDbUser()] = true
	}
	return nil
}

// isIgnored reports whether an event comes from an ignored user or address, e.g. the health agent.
func (t *LoginProfileTrainer) isIgnored(event *genpb.ConnectionEvent) bool {
	if t.ignoredDbUsers[event.GetDbUser()] && event.GetDbUser() != "" {
		return true
	}
	if len(t.ignoredClientRanges) == 0 {
		return false
	}
	clientAddress, err := netip.ParseAddr(event.GetClientAddress())
	if err != nil {
		return false
	}
	for _, ignoredRange := range t.ignoredClientRanges {
		if ignoredRange.Contains(clientAddress.Unmap()) {
			return true
		}
	}
	return false
}

func recordSuccessfulLogin(histories map[string]*seenLoginHistory, key string, timestampMs int64) {
	history := histories[key]
	if history == nil {
		history = &seenLoginHistory{firstSeenMs: timestampMs, lastSeenMs: timestampMs}
		histories[key] = history
	}
	history.successfulLoginCount++
	history.firstSeenMs = min(history.firstSeenMs, timestampMs)
	history.lastSeenMs = max(history.lastSeenMs, timestampMs)
}

// BuildModel returns the login profile. Hourly stats cover every hour of the training period, or from the
// first to the last event when no period is set, so quiet hours count as zero instead of being skipped.
func (t *LoginProfileTrainer) BuildModel() *modelpb.Model {
	profile := &modelpb.LoginProfileModel{}
	profile.SetSuccessfulLoginsByHourOfDay(t.successfulLoginsByHourOfDay[:])

	var seenClientAddresses []*modelpb.SeenClientAddress
	for _, clientAddress := range sortedKeys(t.seenClientAddresses) {
		history := t.seenClientAddresses[clientAddress]
		seenAddress := &modelpb.SeenClientAddress{}
		seenAddress.SetClientAddress(clientAddress)
		seenAddress.SetSuccessfulLoginCount(history.successfulLoginCount)
		seenAddress.SetFirstSeen(timestamppb.New(time.UnixMilli(history.firstSeenMs)))
		seenAddress.SetLastSeen(timestamppb.New(time.UnixMilli(history.lastSeenMs)))
		seenClientAddresses = append(seenClientAddresses, seenAddress)
	}
	profile.SetSeenClientAddresses(seenClientAddresses)

	var seenDbUsers []*modelpb.SeenDbUser
	for _, dbUser := range sortedKeys(t.seenDbUsers) {
		history := t.seenDbUsers[dbUser]
		seenUser := &modelpb.SeenDbUser{}
		seenUser.SetDbUser(dbUser)
		seenUser.SetSuccessfulLoginCount(history.successfulLoginCount)
		seenUser.SetFirstSeen(timestamppb.New(time.UnixMilli(history.firstSeenMs)))
		seenUser.SetLastSeen(timestamppb.New(time.UnixMilli(history.lastSeenMs)))
		seenDbUsers = append(seenDbUsers, seenUser)
	}
	profile.SetSeenDbUsers(seenDbUsers)

	var maxDistinctUsers int64
	for _, usersFromAddress := range t.usersByAddressHour {
		maxDistinctUsers = max(maxDistinctUsers, int64(len(usersFromAddress)))
	}
	profile.SetMaxDistinctUsersPerAddressPerHour(maxDistinctUsers)

	var windowStats []*modelpb.LoginWindowStats
	for windowIndex, windowConfig := range t.config.GetWindows() {
		windowStats = append(windowStats, t.windowAccumulators[windowIndex].toWindowStats(windowConfig))
	}
	profile.SetWindowStats(windowStats)

	if t.hasTrainingPeriod || t.totalLogEntriesProcessed > 0 {
		firstHour := floorDiv(t.minTimestampMs, millisecondsPerHour)
		lastHour := floorDiv(t.maxTimestampMs, millisecondsPerHour)
		if t.hasTrainingPeriod {
			firstHour = floorDiv(t.trainingStartMs, millisecondsPerHour)
			lastHour = floorDiv(t.trainingEndMs-1, millisecondsPerHour)
		}
		var successfulLogins, failedLogins, droppedConnections []int64
		for absoluteHour := firstHour; absoluteHour <= lastHour; absoluteHour++ {
			hourlyCounts := t.countsByAbsoluteHour[absoluteHour]
			if hourlyCounts == nil {
				hourlyCounts = &hourlyConnectionCounts{}
			}
			successfulLogins = append(successfulLogins, hourlyCounts.successfulLogins)
			failedLogins = append(failedLogins, hourlyCounts.failedLogins)
			droppedConnections = append(droppedConnections, hourlyCounts.droppedConnections)
		}
		profile.SetSuccessfulLoginsPerHour(computeHourlyCountStats(successfulLogins))
		profile.SetFailedLoginsPerHour(computeHourlyCountStats(failedLogins))
		profile.SetDroppedConnectionsPerHour(computeHourlyCountStats(droppedConnections))
		profile.SetTrainingHours(lastHour - firstHour + 1)
	}

	scenario := &modelpb.LoginProfileScenario{}
	scenario.SetModelData(profile)
	scenario.SetConfig(t.config)

	model := &modelpb.Model{}
	model.SetLoginProfile(scenario)

	metadata := &modelpb.ModelMetadata{}
	metadata.SetTrainingTime(timestamppb.Now())
	if t.totalLogEntriesProcessed > 0 {
		metadata.SetDataStartTime(timestamppb.New(time.UnixMilli(t.minTimestampMs)))
		metadata.SetDataEndTime(timestamppb.New(time.UnixMilli(t.maxTimestampMs)))
		metadata.SetTotalLogEntriesProcessed(t.totalLogEntriesProcessed)
	}
	model.SetMetadata(metadata)
	return model
}

// computeHourlyCountStats returns the mean, population standard deviation and maximum of hourly counts.
func computeHourlyCountStats(hourlyCounts []int64) *modelpb.HourlyCountStats {
	stats := &modelpb.HourlyCountStats{}
	if len(hourlyCounts) == 0 {
		return stats
	}
	var total, maxCount int64
	for _, count := range hourlyCounts {
		total += count
		maxCount = max(maxCount, count)
	}
	mean := float64(total) / float64(len(hourlyCounts))
	var squaredDeviationTotal float64
	for _, count := range hourlyCounts {
		deviation := float64(count) - mean
		squaredDeviationTotal += deviation * deviation
	}
	stats.SetMean(mean)
	stats.SetStdDev(math.Sqrt(squaredDeviationTotal / float64(len(hourlyCounts))))
	stats.SetMax(maxCount)
	return stats
}

func sortedKeys(histories map[string]*seenLoginHistory) []string {
	keys := make([]string, 0, len(histories))
	for key := range histories {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// floorDiv divides and rounds toward negative infinity, so timestamps before 1970 land in the right hour.
func floorDiv(dividend, divisor int64) int64 {
	quotient := dividend / divisor
	if dividend%divisor != 0 && (dividend < 0) != (divisor < 0) {
		quotient--
	}
	return quotient
}
