// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/droptelemetry"
	"github.com/stretchr/testify/require"
)

func TestFSBInterceptionStartupLog(t *testing.T) {
	for _, tc := range []struct {
		name, mode, source, wantMode, protocols string
		alias                                   bool
	}{
		{"default", "", "default", "credential-bound", "http/1.1", false},
		{"explicit-bound", "credential-bound", "explicit", "credential-bound", "http/1.1", false},
		{"explicit-all", "all", "explicit", "all", "unrestricted", false},
		{"alias", "", "legacy-alias", "credential-bound", "http/1.1", true},
	} {
		for _, version := range []struct{ api, label string }{{constants.ActionsAPIVersion, "v1"}, {constants.ActionsAPIVersionV2, "v2"}} {
			t.Run(tc.name+"/"+version.label, func(t *testing.T) {
				clearFSBInterceptionEnv(t)
				t.Setenv(constants.EnvFastSandboxActionsAPIVersion, version.api)
				if tc.mode != "" {
					t.Setenv(constants.EnvFSBInterceptionMode, tc.mode)
				}
				if tc.alias {
					t.Setenv(constants.EnvExperimentalRevisionRuntime, "true")
					t.Setenv(constants.EnvExperimentalFSBTLSAdmission, "true")
				}
				old := fsbMitmproxyHome
				fsbMitmproxyHome = func() (string, error) { return t.TempDir(), nil }
				t.Cleanup(func() { fsbMitmproxyHome = old })
				mode, err := revisionRuntimeStartup(constants.ProfileFastSandbox)
				require.NoError(t, err)
				err = validateActionInterceptionPair(version.api, mode)
				if version.api == constants.ActionsAPIVersionV2 && tc.wantMode == "credential-bound" {
					require.ErrorContains(t, err, "credential-bound requires Actions v1")
					require.ErrorContains(t, err, constants.EnvFSBInterceptionMode+"=all")
					return
				}
				require.NoError(t, err)
				var lines []string
				logFastSandboxInterception(constants.ProfileFastSandbox, mode, version.api, func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) })
				require.Equal(t, []string{fmt.Sprintf("fast-sandbox interception resolved: mode=%s source=%s actions=%s bound-host-protocols=%s", tc.wantMode, tc.source, version.label, tc.protocols)}, lines)
			})
		}
	}
}

func TestFSBInterceptionStartupLogSidecar(t *testing.T) {
	for _, profile := range []string{"", "sidecar"} {
		logFastSandboxInterception(profile, fastSandboxInterceptionMode{}, constants.ActionsAPIVersion, func(string, ...any) { t.Fatal("sidecar emitted Fast Sandbox startup log") })
	}
}

func TestFSBInterceptionInvalidModeBeforeLog(t *testing.T) {
	clearFSBInterceptionEnv(t)
	for _, value := range []string{"", " ", "private-selector.invalid"} {
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			t.Setenv(constants.EnvFSBInterceptionMode, value)
			_, err := revisionRuntimeStartup(constants.ProfileFastSandbox)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private-selector")
		})
	}
}

func TestFastSandboxActionInterceptionStartup(t *testing.T) {
	const child = "OSEP_TEST_ACTION_INTERCEPTION_STARTUP"
	if os.Getenv(child) == "1" {
		mode, err := resolveFastSandboxInterceptionMode(constants.ProfileFastSandbox)
		require.NoError(t, err)
		runFastSandboxProfile(context.Background(), nil, mode)
		t.Fatal("profile returned without validating the fixture")
	}
	for _, tc := range []struct {
		version, mode string
		reject        bool
	}{
		{constants.ActionsAPIVersionV2, "", true},
		{constants.ActionsAPIVersionV2, "credential-bound", true},
		{constants.ActionsAPIVersionV2, "all", false},
		{constants.ActionsAPIVersion, "", false},
	} {
		t.Run(tc.version+"/"+tc.mode, func(t *testing.T) {
			clearFSBInterceptionEnv(t)
			t.Setenv(child, "1")
			t.Setenv(constants.EnvFastSandboxActionsAPIVersion, tc.version)
			t.Setenv(constants.EnvEgressPolicyDir, t.TempDir())
			if tc.mode != "" {
				t.Setenv(constants.EnvFSBInterceptionMode, tc.mode)
			}
			// This later configuration check terminates allowed cases before nft or DNS setup.
			t.Setenv(droptelemetry.EnvMode, "invalid-fixture")
			out, err := exec.Command(os.Args[0], "-test.run=^TestFastSandboxActionInterceptionStartup$").CombinedOutput()
			require.Error(t, err)
			if tc.reject {
				require.Contains(t, string(out), "credential-bound requires Actions v1")
				require.NotContains(t, string(out), "fast-sandbox interception resolved")
				require.NotContains(t, string(out), "drop telemetry configuration")
			} else {
				require.Contains(t, string(out), "fast-sandbox interception resolved")
				require.Contains(t, string(out), "drop telemetry configuration")
			}
		})
	}
}
