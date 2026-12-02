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

package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
)

// AlwaysRulesDigest includes the operator port floor, which the public
// EgressRule JSON intentionally omits. Preserve rule order for first-match
// domain evaluation. Normalize spellings and port permutations within rules.
func AlwaysRulesDigest(deny, allow []EgressRule) string {
	type rule struct {
		Action string
		Target string
		Ports  []int
		Ranges []PortRange
	}
	normalized := func(rules []EgressRule) []rule {
		out := make([]rule, 0, len(rules))
		for _, r := range rules {
			target := normalizeDomainPattern(r.Target)
			if addr, err := netip.ParseAddr(r.Target); err == nil {
				target = addr.String()
			} else if prefix, err := netip.ParsePrefix(r.Target); err == nil {
				target = prefix.Masked().String()
			}
			ports := append([]int{}, r.Ports...)
			slices.Sort(ports)
			out = append(out, rule{r.Action, target, slices.Compact(ports), mergeRanges(r.PortRanges)})
		}
		return out
	}
	raw, _ := json.Marshal([2][]rule{normalized(deny), normalized(allow)})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
