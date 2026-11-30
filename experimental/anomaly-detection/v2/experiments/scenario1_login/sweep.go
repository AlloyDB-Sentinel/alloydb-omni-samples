package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/durationpb"

	modelpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
)

// settingSweep tries several values of one detection setting while every other setting stays at its default.
type settingSweep struct {
	// Dotted field path in LoginDetectionConfig, e.g. "odd_hour.weight" or "alert_line".
	settingPath string
	values      []string
}

// parseSettingSweep reads a flag value like "odd_hour.weight=1,2,3".
func parseSettingSweep(flagValue string) (settingSweep, error) {
	settingPath, valueList, hasValues := strings.Cut(flagValue, "=")
	if !hasValues || settingPath == "" || valueList == "" {
		return settingSweep{}, fmt.Errorf("sweep %q must look like setting.path=value1,value2", flagValue)
	}
	sweep := settingSweep{settingPath: strings.TrimSpace(settingPath)}
	for _, value := range strings.Split(valueList, ",") {
		sweep.values = append(sweep.values, strings.TrimSpace(value))
	}
	// Check every value now, so a typo fails before any data is generated.
	for _, value := range sweep.values {
		if err := setDetectionSetting(&modelpb.LoginDetectionConfig{}, sweep.settingPath, value); err != nil {
			return settingSweep{}, err
		}
	}
	return sweep, nil
}

// settingsCombination is one detection config to score: the defaults with at most one setting changed.
type settingsCombination struct {
	// Empty for the defaults.
	settingPath string
	value       string
	config      *modelpb.LoginDetectionConfig
}

func (c settingsCombination) label() string {
	if c.settingPath == "" {
		return "defaults"
	}
	return c.settingPath + "=" + c.value
}

// buildSettingsCombinations returns the defaults first, then one combination per sweep value.
func buildSettingsCombinations(defaultConfig *modelpb.LoginDetectionConfig, sweeps []settingSweep) ([]settingsCombination, error) {
	combinations := []settingsCombination{{config: defaultConfig}}
	for _, sweep := range sweeps {
		for _, value := range sweep.values {
			config := proto.Clone(defaultConfig).(*modelpb.LoginDetectionConfig)
			if err := setDetectionSetting(config, sweep.settingPath, value); err != nil {
				return nil, err
			}
			combinations = append(combinations, settingsCombination{settingPath: sweep.settingPath, value: value, config: config})
		}
	}
	return combinations, nil
}

// setDetectionSetting sets the number or on/off field at a dotted path such as "scanner.min_count".
func setDetectionSetting(config *modelpb.LoginDetectionConfig, settingPath, value string) error {
	fieldNames := strings.Split(settingPath, ".")
	message := config.ProtoReflect()
	for i, fieldName := range fieldNames {
		field := message.Descriptor().Fields().ByName(protoreflect.Name(fieldName))
		if field == nil {
			return fmt.Errorf("setting %q: %s has no field %q", settingPath, message.Descriptor().Name(), fieldName)
		}
		isLastField := i == len(fieldNames)-1
		if !isLastField {
			if field.Kind() != protoreflect.MessageKind {
				return fmt.Errorf("setting %q: %q is not a group of settings", settingPath, fieldName)
			}
			message = message.Mutable(field).Message()
			continue
		}
		fieldValue, err := parseFieldValue(field, value)
		if err != nil {
			return fmt.Errorf("setting %q: %w", settingPath, err)
		}
		message.Set(field, fieldValue)
	}
	return nil
}

func parseFieldValue(field protoreflect.FieldDescriptor, value string) (protoreflect.Value, error) {
	switch field.Kind() {
	case protoreflect.DoubleKind:
		number, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return protoreflect.Value{}, fmt.Errorf("%q is not a number", value)
		}
		return protoreflect.ValueOfFloat64(number), nil
	case protoreflect.Int64Kind:
		number, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return protoreflect.Value{}, fmt.Errorf("%q is not a whole number", value)
		}
		return protoreflect.ValueOfInt64(number), nil
	case protoreflect.Int32Kind:
		number, err := strconv.ParseInt(value, 10, 32)
		if err != nil {
			return protoreflect.Value{}, fmt.Errorf("%q is not a whole number", value)
		}
		return protoreflect.ValueOfInt32(int32(number)), nil
	case protoreflect.BoolKind:
		isEnabled, err := strconv.ParseBool(value)
		if err != nil {
			return protoreflect.Value{}, fmt.Errorf("%q is not true or false", value)
		}
		return protoreflect.ValueOfBool(isEnabled), nil
	case protoreflect.MessageKind:
		// Window lengths, written like 15m or 1h.
		if field.Message().FullName() != (&durationpb.Duration{}).ProtoReflect().Descriptor().FullName() {
			break
		}
		duration, err := time.ParseDuration(value)
		if err != nil || duration <= 0 {
			return protoreflect.Value{}, fmt.Errorf("%q is not a positive duration such as 15m or 1h", value)
		}
		return protoreflect.ValueOfMessage(durationpb.New(duration).ProtoReflect()), nil
	}
	return protoreflect.Value{}, fmt.Errorf("field %q cannot be swept (type %v)", field.Name(), field.Kind())
}
