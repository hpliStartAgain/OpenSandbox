// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter_test

import (
	"io"
	"testing"
	"time"
)

func TestPositiveTimeoutPendingAfterReceipt(t *testing.T) {
	cases := []struct {
		name, mode string
		sequence   []string
		status     int
		probes     int
	}{
		{"converges", "", []string{"Pending", "Pending", "Running"}, 204, 4},
		{"final-probe-reconverges", "", []string{"Running", "Pending", "Pending", "Running", "Running"}, 204, 6},
		{"missing-transition", "missing-transition", []string{"Pending", "Running"}, 409, 2},
		{"never-converges", "", []string{"Pending"}, 503, 2},
		{"slow-read-budget", "pending-slowread", []string{"Pending"}, 503, 2},
		{"wrong-receipt", "pending-wrong-receipt", []string{"Pending", "Running"}, 503, 2},
		{"pause-wins", "", []string{"Pending", "Paused"}, 409, 2},
		{"pausing-wins", "", []string{"Pending", "Pausing"}, 409, 2},
		{"resume-wins", "", []string{"Pending", "Resuming"}, 409, 2},
		{"terminal-wins", "", []string{"Pending", "Terminated"}, 404, 2},
		{"unknown-wins", "", []string{"Pending", "FutureState"}, 503, 2},
		{"failed-wins", "", []string{"Pending", "Failed"}, 503, 2},
		{"created-changes", "pending-created", []string{"Pending", "Running"}, 409, 2},
		{"scope-changes", "pending-scope", []string{"Pending", "Running"}, 409, 2},
		{"revision-changes", "pending-revision", []string{"Pending", "Running"}, 409, 2},
		{"id-changes", "pending-id", []string{"Pending", "Running"}, 409, 2},
		{"transition-changes", "pending-transition", []string{"Pending", "Running"}, 409, 2},
		{"expiry-changes", "pending-expiry", []string{"Pending", "Running"}, 409, 2},
		{"expiry-missing", "pending-null-expiry", []string{"Pending", "Running"}, 409, 2},
		{"expired", "pending-expired", []string{"Pending", "Running"}, 409, 2},
		{"bad-receipt", "pending-bad-receipt", []string{"Pending", "Running"}, 503, 2},
		{"lost-receipt", "pending-drop", []string{"Pending", "Running"}, 503, 2},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			f := newTimeoutHTTP(t, true, tt.mode)
			f.sequence = tt.sequence
			if tt.mode != "missing-transition" {
				f.transition = f.created
			}
			started := time.Now()
			res := f.request(t, `{"timeout":59}`)
			if res.StatusCode != tt.status {
				b, _ := io.ReadAll(res.Body)
				t.Fatalf("status=%d want=%d body=%s", res.StatusCode, tt.status, b)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.renews != 1 || f.inits != 0 || f.probes != tt.probes {
				t.Fatalf("renews=%d init=%d probes=%d want=%d", f.renews, f.inits, f.probes, tt.probes)
			}
			if !f.sent.Equal(f.now.Add(59*time.Second).Truncate(time.Microsecond)) && tt.mode != "pending-expired" {
				t.Fatal("deadline moved")
			}
			if tt.name == "never-converges" && (f.postReads < 2 || time.Since(started) > time.Second) {
				t.Fatalf("polling is not bounded, reads=%d", f.postReads)
			}
			if (tt.mode == "pending-drop" || tt.mode == "pending-bad-receipt" || tt.mode == "pending-wrong-receipt") && f.postReads != 1 {
				t.Fatalf("polled after ambiguous receipt: %d", f.postReads)
			}
			if tt.status != 204 && res.Header.Get("Should-Retry") != "false" {
				t.Fatal("failed reconciliation permits replay")
			}
		})
	}
}
