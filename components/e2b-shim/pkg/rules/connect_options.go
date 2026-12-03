// Copyright 2026 The OpenSandbox Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rules

// ValidateConnectTimeout validates the pinned SDK's connect object. Connect has
// no create minimum; it still requires a positive integer within profile limits.
func ValidateConnectTimeout(raw []byte, policy TimeoutPolicy) (int64, error) {
	fields, err := decodeUniqueObjectFields("connect request", raw)
	if err != nil {
		return 0, err
	}
	for key := range fields {
		if key != "timeout" && key != "memory" {
			return 0, ErrUnknownField
		}
	}
	if memory, present := fields["memory"]; present {
		v, err := decodeStrictBool("memory", memory)
		if err != nil {
			return 0, err
		}
		if !v {
			return 0, ErrUnsupportedOption
		}
	}
	timeout, present := fields["timeout"]
	decision, err := EvaluateTimeout(TimeoutOpConnectRunning, present, timeout, policy)
	return decision.EffectiveSeconds, err
}
