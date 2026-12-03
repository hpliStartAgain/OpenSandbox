// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

package rules

// ValidateSetTimeoutRequest reuses the strict object decoder and timeout policy.
func ValidateSetTimeoutRequest(raw []byte, policy TimeoutPolicy) (TimeoutDecision, error) {
	fields, err := decodeUniqueObjectFields("request body", raw)
	if err != nil {
		return TimeoutDecision{}, err
	}
	for key := range fields {
		if key != "timeout" {
			return TimeoutDecision{}, ErrUnknownField
		}
	}
	value, present := fields["timeout"]
	return EvaluateTimeout(TimeoutOpSetTimeout, present, value, policy)
}
