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

// ValidatePauseRequest accepts the pinned SDK's full-state pause only. No value
// is defaulted/coerced: omitted memory or boolean true are the entire profile.
func ValidatePauseRequest(raw []byte) error {
	fields, err := decodeUniqueObjectFields("pause request", raw)
	if err != nil {
		return err
	}
	for k, raw := range fields {
		if k != "memory" {
			return ErrUnknownField
		}
		v, err := decodeStrictBool("memory", raw)
		if err != nil {
			return err
		}
		if !v {
			return ErrUnsupportedOption
		}
	}
	return nil
}
