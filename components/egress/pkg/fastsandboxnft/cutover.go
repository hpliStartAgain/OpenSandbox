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

package fastsandboxnft

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
)

// PolicyCutover identifies one deny interval on one registration. A stale
// owner cannot open traffic after a reset or an address takeover.
type PolicyCutover struct {
	subject   subject.Subject
	implicit  bool // a deny-first lifecycle reset, released by the next policy
	confirmed bool
}

type dnsEpoch struct {
	closed  atomic.Bool
	writers sync.RWMutex
}

func (e *dnsEpoch) publish(write func()) bool {
	e.writers.RLock()
	defer e.writers.RUnlock()
	if e.closed.Load() {
		return false
	}
	write()
	return true
}

func (e *dnsEpoch) drain() {
	if e != nil {
		e.writers.Lock()
		e.writers.Unlock()
	}
}

// DNSReplyPermit pins the registration before upstream lookup. Its callback
// covers only lease installation and response delivery, never upstream I/O.
func (a *Applier) DNSReplyPermit(s subject.Subject, remote netip.Addr) func(func()) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	inst, ok := a.subjects[s]
	if !ok || inst.att.IP != remote.Unmap() || inst.gate != nil || inst.dns == nil || inst.dns.closed.Load() {
		return nil
	}
	return inst.dns.publish
}

// BeginPolicyCutover denies both directions before the caller can send a
// receiver Commit. Retrying after an ambiguous nft result reasserts the
// gate. The caller serializes transaction ownership per registration.
func (a *Applier) BeginPolicyCutover(ctx context.Context, s subject.Subject) (*PolicyCutover, error) {
	var retired *dnsEpoch
	defer func() { retired.drain() }()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.opts.SubjectCutover || a.opts.MitmRedirectPort <= 0 {
		return nil, errors.New("subject policy cutover unavailable")
	}
	inst, ok := a.subjects[s]
	if !ok {
		return nil, ErrUnknownSubject
	}
	retired = inst.dns
	if inst.gate == nil || inst.gate.implicit {
		inst.gate = &PolicyCutover{subject: s}
		inst.reviewEstablished = true
		retired.closed.Store(true)
		a.subjects[s] = inst
	}
	if inst.gate.confirmed {
		return inst.gate, nil
	}
	var b strings.Builder
	writeCutoverMember(&b, s, inst)
	for _, family := range []string{"v4", "v6"} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", TableName, dynSetName(s, family))
	}
	if _, err := a.run(ctx, b.String()); err != nil {
		return nil, err
	}
	delete(a.states, s)
	inst.gate.confirmed = true
	return inst.gate, nil
}

// HoldPolicyCutoverForReady preserves deny-first for a registration whose
// policy is still pending data-plane readiness. Only the lifecycle owner's
// later scoped apply opens this interval.
func (a *Applier) HoldPolicyCutoverForReady(gate *PolicyCutover) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if gate == nil {
		return errors.New("missing policy cutover")
	}
	inst, ok := a.subjects[gate.subject]
	if !ok || inst.gate != gate || !gate.confirmed || inst.pol != nil {
		return errors.New("deny-first policy cutover changed")
	}
	inst.gate = &PolicyCutover{subject: gate.subject, implicit: true, confirmed: true}
	// The explicit gate retired the previous DNS epoch. The gate itself
	// holds new lookups until the real ready hook successfully applies policy.
	inst.dns = &dnsEpoch{}
	a.subjects[gate.subject] = inst
	return nil
}

// ReadyPolicyCutover pins the deny-first interval for the lifecycle owner.
// The caller holds the registration's lifecycle serialization through apply.
func (a *Applier) ReadyPolicyCutover(s subject.Subject) *PolicyCutover {
	a.mu.Lock()
	defer a.mu.Unlock()
	gate := a.subjects[s].gate
	if gate != nil && gate.implicit {
		return gate
	}
	return nil
}

// EndPolicyCutover opens a confirmed interval after the owner installs and
// publishes the intended policy. Established traffic still traverses the
// subject's current original-destination policy in both directions.
func (a *Applier) EndPolicyCutover(ctx context.Context, gate *PolicyCutover) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if gate == nil {
		return errors.New("missing policy cutover")
	}
	inst, ok := a.subjects[gate.subject]
	if !ok || inst.gate != gate || gate.implicit || !gate.confirmed || inst.pol == nil {
		return errors.New("subject policy cutover changed")
	}
	var b strings.Builder
	writeOpenCutover(&b, inst.att.IP)
	if _, err := a.run(ctx, b.String()); err != nil {
		return err
	}
	inst.gate, inst.dns = nil, &dnsEpoch{}
	a.subjects[gate.subject] = inst
	return nil
}

func cutoverFamily(ip netip.Addr) string {
	if ip.Is4() {
		return "v4"
	}
	return "v6"
}

func writeCutoverHeader(b *strings.Builder) {
	for _, f := range []string{"v4", "v6"} {
		fmt.Fprintf(b, "add set inet %s cutover_%s { type ip%s_addr; }\n", TableName, f, f)
		fmt.Fprintf(b, "add map inet %s reviewed_%s { type ip%s_addr : verdict; }\n", TableName, f, f)
		fmt.Fprintf(b, "add map inet %s forward_review_%s { type ip%s_addr : verdict; }\n", TableName, f, f)
	}
	// Before DNAT and after conntrack lookup. Local DNS/MITM replies do
	// not traverse PREROUTING and need the same checks on OUTPUT.
	for _, hook := range []string{"prerouting", "output"} {
		name := "cutover_" + hook
		fmt.Fprintf(b, "add chain inet %s %s { type filter hook %s priority -150; policy accept; }\n", TableName, name, hook)
		for _, f := range []struct{ expr, family string }{{"ip", "v4"}, {"ip6", "v6"}} {
			for _, field := range []string{f.expr + " saddr", f.expr + " daddr", "ct original " + f.expr + " saddr"} {
				fmt.Fprintf(b, "add rule inet %s %s %s @cutover_%s drop\n", TableName, name, field, f.family)
			}
		}
	}
}

// established checks use the conntrack original destination, even on the
// reply leg. Restrict local delivery to intercepted TCP. The gateway DNS
// service has its own policy dispatcher.
func writeReviewedEstablished(b *strings.Builder, chain, condition string) {
	table := "reviewed"
	if chain == dispatchChain {
		table = "forward_review"
	}
	for _, f := range []struct{ expr, family string }{{"ip", "v4"}, {"ip6", "v6"}} {
		fmt.Fprintf(b, "add rule inet %s %s %sct state established,related ct original %s saddr vmap @%s_%s\n",
			TableName, chain, condition, f.expr, table, f.family)
	}
}

// FORWARD can drop or return to its bridge hook. An explicit accept from
// a jumped INPUT verdict chain is only appropriate for local delivery.
func writeForwardReview(b *strings.Builder, s subject.Subject, pol *policy.NetworkPolicy) {
	chain := subjectChain(s) + "_review"
	fmt.Fprintf(b, "add chain inet %s %s\nflush chain inet %s %s\n", TableName, chain, TableName, chain)
	writeOriginalDestinationRules(b, s, pol, chain, "return")
}

func writeCutoverMember(b *strings.Builder, s subject.Subject, inst installedSubject) {
	f := cutoverFamily(inst.att.IP)
	if inst.reviewEstablished {
		writeForwardReview(b, s, inst.pol)
		fmt.Fprintf(b, "add element inet %s forward_review_%s { %s : jump %s_review }\n", TableName, f, inst.att.IP, subjectChain(s))
		fmt.Fprintf(b, "add element inet %s reviewed_%s { %s : jump %s }\n", TableName, f, inst.att.IP, subjectChainIn(s))
	}
	if inst.gate != nil {
		fmt.Fprintf(b, "add element inet %s cutover_%s { %s }\n", TableName, f, inst.att.IP)
	}
}

func writeOpenCutover(b *strings.Builder, addr netip.Addr) {
	// A previous delete may have committed before returning an error.
	f := cutoverFamily(addr)
	fmt.Fprintf(b, "add element inet %s cutover_%s { %s }\n", TableName, f, addr)
	fmt.Fprintf(b, "delete element inet %s cutover_%s { %s }\n", TableName, f, addr)
}

func writeRemoveCutover(b *strings.Builder, s subject.Subject, inst installedSubject) {
	if inst.reviewEstablished {
		// The first gate installation itself may have returned an uncertain error.
		writeCutoverMember(b, s, inst)
		fmt.Fprintf(b, "delete element inet %s forward_review_%s { %s }\n", TableName, cutoverFamily(inst.att.IP), inst.att.IP)
		fmt.Fprintf(b, "delete chain inet %s %s_review\n", TableName, subjectChain(s))
		fmt.Fprintf(b, "delete element inet %s reviewed_%s { %s }\n", TableName, cutoverFamily(inst.att.IP), inst.att.IP)
		if inst.gate != nil {
			writeOpenCutover(b, inst.att.IP)
		}
	}
}
