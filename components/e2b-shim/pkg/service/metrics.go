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

package service

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
)

// These enums are the complete series budget; no request-derived string is
// ever retained, formatted, or used as a metric label.
var operations = [...]string{"create", "delete", "connect", "pause", "get_info", "list", "set_timeout", "command", "file", "envd_other", "unknown"}
var results = [...]string{"success", "auth_rejected", "rejected", "unavailable", "canceled", "internal_error", "unsupported", "redirect"}

const operationCount = len(operations)
const resultCount = len(results)

var latencyBounds = [...]float64{0.005, 0.025, 0.1, 0.5, 2.5, 10, 60}

type observation struct {
	count   uint64
	sum     float64
	buckets [7]uint64
}

// Observe wraps the normal user handler without reading request/response
// bodies or buffering streams. Liveness and operations scrapes are excluded.
// Completion latency includes the entire forwarded stream, not command time.
func (o *Operations) Observe(next http.Handler) http.Handler {
	role := 0
	if o.role == "router" {
		role = 1
	}
	return o.observe(role, next)
}

// ObserveRouter retains the one real admission/shutdown owner in serve mode.
func (o *Operations) ObserveRouter(next DrainingHandler) DrainingHandler {
	return o.observe(1, next).(DrainingHandler)
}
func (o *Operations) observe(role int, next http.Handler) http.Handler {
	observed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == config.HealthPath {
			next.ServeHTTP(w, r)
			return
		}
		op := o.operation(role, r)
		start := time.Now()
		out := &metricWriter{ResponseWriter: w, status: http.StatusOK}
		completed := false
		defer func() {
			result := 0
			switch {
			case !completed:
				result = 5
			case r.Context().Err() != nil:
				result = 4
			case out.status == 401 || out.status == 403:
				result = 1
			case out.status == 501:
				result = 6
			case out.status >= 300 && out.status < 400:
				result = 7
			case out.status >= 500:
				result = 3
			case out.status >= 400:
				result = 2
			}
			seconds := time.Since(start).Seconds()
			o.mu.Lock()
			sample := &o.metrics[role][op][result]
			sample.count++
			sample.sum += seconds
			for i, bound := range latencyBounds {
				if seconds <= bound {
					sample.buckets[i]++
				}
			}
			o.mu.Unlock()
		}()
		next.ServeHTTP(out, r)
		completed = true
	})
	// Preserve an existing safe drain capability without inventing one for
	// handlers that have none. Admission ownership remains with the router.
	if drainer, ok := next.(interface{ Shutdown(context.Context) error }); ok {
		return &observedDrainer{Handler: observed, shutdown: drainer.Shutdown, operations: o}
	}
	return observed
}

type observedDrainer struct {
	http.Handler
	shutdown   func(context.Context) error
	operations *Operations
}

func (h *observedDrainer) Shutdown(ctx context.Context) error {
	h.operations.Stop()
	return h.shutdown(ctx)
}

func (o *Operations) operation(role int, r *http.Request) int {
	if role == 1 {
		switch {
		case strings.HasPrefix(r.URL.Path, "/process.Process/"):
			return 7
		case strings.HasPrefix(r.URL.Path, "/filesystem.Filesystem/"), r.URL.Path == "/files", strings.HasPrefix(r.URL.Path, "/files/"):
			return 8
		default:
			return 9
		}
	}
	sub, ok := strings.CutPrefix(r.URL.Path, o.prefix+"/")
	if !ok {
		return 10
	}
	parts := strings.Split(sub, "/")
	if sub == "v2/sandboxes" {
		if r.Method == http.MethodPost {
			return 0
		}
		if r.Method == http.MethodGet {
			return 5
		}
	}
	if len(parts) == 4 && parts[0] == "v2" && parts[1] == "sandboxes" && parts[2] != "" && parts[3] == "connect" && r.Method == http.MethodPost {
		return 2
	}
	if len(parts) >= 2 && parts[0] == "sandboxes" && parts[1] != "" {
		if len(parts) == 2 {
			if r.Method == http.MethodDelete {
				return 1
			}
			if r.Method == http.MethodGet {
				return 4
			}
		}
		if len(parts) == 3 && r.Method == http.MethodPost {
			if parts[2] == "pause" {
				return 3
			}
			if parts[2] == "timeout" {
				return 6
			}
		}
	}
	return 10
}

func (o *Operations) writeMetrics(w http.ResponseWriter) {
	o.mu.Lock()
	samples, ready, checked, class := o.metrics, o.ready, o.checked, o.lastClass
	o.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if o.stopped.Load() {
		class = "draining"
	}
	_, _ = fmt.Fprint(w, "# HELP e2b_shim_candidate_pins_info Source candidates, not runtime evidence.\n# TYPE e2b_shim_candidate_pins_info gauge\n# TYPE e2b_shim_ready gauge\n# TYPE e2b_shim_readiness_checked_timestamp_seconds gauge\n# TYPE e2b_shim_readiness_result gauge\n")
	for _, role := range [...]string{"adapter", "router"} {
		if o.role != "serve" && o.role != role {
			continue
		}
		// These pins describe source candidates; no runtime version is fabricated.
		_, _ = fmt.Fprintf(w, "e2b_shim_candidate_pins_info{role=%q,sdk_candidate=\"2.62.1\",envd_candidate=\"0.8.0\",profile=\"osep0027_v1\"} 1\n", role)
		value := 0
		if ready && !o.stopped.Load() && time.Since(checked) < readinessCacheTTL {
			value = 1
		}
		timestamp := float64(0)
		if !checked.IsZero() {
			timestamp = float64(checked.UnixNano()) / 1e9
		}
		_, _ = fmt.Fprintf(w, "e2b_shim_ready{role=%q} %d\ne2b_shim_readiness_checked_timestamp_seconds{role=%q} %g\ne2b_shim_readiness_result{role=%q,result=%q} 1\n", role, value, role, timestamp, role, class)
	}

	_, _ = fmt.Fprint(w, "# HELP e2b_shim_requests_total Completed user requests by fixed operation and result class.\n# TYPE e2b_shim_requests_total counter\n# HELP e2b_shim_request_duration_seconds User request completion latency, including streams.\n# TYPE e2b_shim_request_duration_seconds histogram\n")
	for roleIndex, plane := range samples {
		role := [...]string{"adapter", "router"}[roleIndex]
		for op, row := range plane {
			for result, s := range row {
				if s.count == 0 {
					continue
				}
				labels := fmt.Sprintf("role=%q,operation=%q,result=%q", role, operations[op], results[result])
				_, _ = fmt.Fprintf(w, "e2b_shim_requests_total{%s} %d\n", labels, s.count)
				for i, bound := range latencyBounds {
					_, _ = fmt.Fprintf(w, "e2b_shim_request_duration_seconds_bucket{%s,le=\"%g\"} %d\n", labels, bound, s.buckets[i])
				}
				_, _ = fmt.Fprintf(w, "e2b_shim_request_duration_seconds_bucket{%s,le=\"+Inf\"} %d\ne2b_shim_request_duration_seconds_sum{%s} %g\ne2b_shim_request_duration_seconds_count{%s} %d\n", labels, s.count, labels, s.sum, labels, s.count)
			}
		}
	}
}

// Preserve streaming, response control and upgrades through the observer.
type metricWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *metricWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *metricWriter) WriteHeader(status int) {
	if !w.wrote && (status >= 200 || status == 101) {
		w.status, w.wrote = status, true
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *metricWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}
func (w *metricWriter) Flush() { _ = w.FlushError() }
func (w *metricWriter) FlushError() error {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}
func (w *metricWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}
