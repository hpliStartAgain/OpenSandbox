//go:build ignore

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

// PID 1 in the disposable Firecracker HTTP fixture.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"
)

const host = "api.example.com"

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "198.18.0.1:53")
	}}
	for _, phase := range []string{"first", "second"} {
		for {
			ips, err := resolver.LookupIP(ctx, "ip4", host)
			if err != nil {
				return err
			}
			if len(ips) != 1 || ips[0].String() != "192.0.2.19" {
				return errors.New("unexpected fixture DNS answer")
			}
			// Open each transport after its DNS answer, including after rotation.
			tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ips[0].String(), "80"))
			}}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/"+phase, nil)
			if err != nil {
				return err
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				return err
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 32))
			resp.Body.Close()
			if err != nil {
				return err
			}
			if resp.StatusCode == 200 && string(body) == phase {
				fmt.Printf("GUEST_HTTP phase=%s dns=%s protocol=%s status=%d\n", phase, ips[0], resp.Proto, resp.StatusCode)
				break
			}
			// The host rotates after observing the first authenticated request.
			if phase != "second" || resp.StatusCode != 200 || (string(body) != "first" && string(body) != "absent") {
				return errors.New("unexpected origin response")
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Println("GUEST_HTTP_FAIL", err)
	} else {
		fmt.Println("GUEST_HTTP_PASS")
	}
	syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	select {}
}
