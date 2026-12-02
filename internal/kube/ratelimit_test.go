/*
Copyright 2026 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package kube

import (
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	flowcontrolapi "k8s.io/api/flowcontrol/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/flowcontrol"
)

func TestRateLimitsFor(t *testing.T) {
	probeErr := errors.New("connection refused")
	probeCases := []struct {
		name       string
		apfEnabled bool
		err        error
	}{
		{name: "APF detected", apfEnabled: true},
		{name: "APF disabled", apfEnabled: false},
		{name: "probe error", err: probeErr},
	}

	configs := []struct {
		name      string
		qps       *float32
		burst     *int32
		expProbes int
		expQPS    func(apf bool, err error) float32
		expBurst  func(apf bool, err error) int32
	}{
		{
			name:      "unset (Auto)",
			expProbes: 1,
			expQPS: func(apf bool, err error) float32 {
				if err == nil && apf {
					return -1
				}
				return 20
			},
			expBurst: func(apf bool, err error) int32 {
				if err == nil && apf {
					return -1
				}
				return 50
			},
		},
		{
			name:      "explicit limits",
			qps:       new(float32(10.5)),
			burst:     new(int32(25)),
			expProbes: 0,
			expQPS:    func(bool, error) float32 { return 10.5 },
			expBurst:  func(bool, error) int32 { return 25 },
		},
		{
			name:      "explicit -1",
			qps:       new(float32(-1)),
			burst:     new(int32(-1)),
			expProbes: 0,
			expQPS:    func(bool, error) float32 { return -1 },
			expBurst:  func(bool, error) int32 { return -1 },
		},
	}

	for _, cfg := range configs {
		for _, pc := range probeCases {
			t.Run(cfg.name+"/"+pc.name, func(t *testing.T) {
				var calls int
				gotQPS, gotBurst, gotProbeErr, err := RateLimitsFor(cfg.qps, cfg.burst, func() (bool, error) {
					calls++
					return pc.apfEnabled, pc.err
				})
				require.NoError(t, err)
				assert.Equal(t, cfg.expProbes, calls)
				assert.Equal(t, cfg.expQPS(pc.apfEnabled, pc.err), gotQPS)
				assert.Equal(t, cfg.expBurst(pc.apfEnabled, pc.err), gotBurst)
				if cfg.expProbes == 1 && pc.err != nil {
					assert.ErrorIs(t, gotProbeErr, pc.err)
				} else {
					assert.NoError(t, gotProbeErr)
				}
			})
		}
	}

	invalid := []struct {
		name  string
		qps   *float32
		burst *int32
	}{
		{"half-set qps", new(float32(20)), nil},
		{"half-set burst", nil, new(int32(50))},
		{"zero", new(float32(0)), new(int32(0))},
		{"fractional negative", new(float32(-0.5)), new(int32(10))},
		{"burst < qps", new(float32(20)), new(int32(10))},
		{"mismatched -1", new(float32(-1)), new(int32(10))},
		{"NaN", new(float32(math.NaN())), new(int32(10))},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			var calls int
			_, _, _, err := RateLimitsFor(tc.qps, tc.burst, func() (bool, error) { calls++; return true, nil })
			assert.Error(t, err)
			assert.Equal(t, 0, calls)
		})
	}
}

func TestConfigureRateLimits(t *testing.T) {
	cases := []struct {
		name        string
		apf         bool
		invalidHost bool
		initialQPS  float32
		qps         *float32
		burst       *int32
		expQPS      float32
		expBurst    int
		expLimited  bool
		expProbes   int32
		expLog      string
		expNoWarn   bool
	}{
		{name: "auto APF enabled", apf: true, initialQPS: 10, expQPS: -1, expBurst: -1, expProbes: 1},
		{name: "auto APF disabled fallback from -1", apf: false, initialQPS: -1, expQPS: 20, expBurst: 50, expLimited: true, expProbes: 1, expLog: "falling back to client-side rate limiting"},
		{name: "auto probe error fallback", invalidHost: true, expQPS: 20, expBurst: 50, expLimited: true, expLog: "Failed to determine whether API Priority and Fairness is enabled"},
		{name: "explicit honored despite APF", apf: true, qps: new(float32(20)), burst: new(int32(50)), expQPS: 20, expBurst: 50, expLimited: true, expNoWarn: true},
		{name: "explicit low QPS warns", qps: new(float32(4)), burst: new(int32(10)), expQPS: 4, expBurst: 10, expLimited: true, expLog: "WARNING:"},
		{name: "explicit -1 disables without probing", initialQPS: 10, qps: new(float32(-1)), burst: new(int32(-1)), expQPS: -1, expBurst: -1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var probes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				probes.Add(1)
				if tc.apf {
					w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "flow-uid")
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			host := srv.URL
			if tc.invalidHost {
				host = "://invalid"
			}
			cfg := &rest.Config{Host: host, QPS: tc.initialQPS}
			if tc.initialQPS > 0 {
				cfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(tc.initialQPS, 10)
			}

			var mu sync.Mutex
			var logs []string
			logger := funcr.New(func(_, args string) {
				mu.Lock()
				logs = append(logs, args)
				mu.Unlock()
			}, funcr.Options{Verbosity: 2})

			require.NoError(t, ConfigureRateLimits(t.Context(), logger, cfg, tc.qps, tc.burst))
			assert.Equal(t, tc.expProbes, probes.Load())
			assert.Equal(t, tc.expQPS, cfg.QPS)
			assert.Equal(t, tc.expBurst, cfg.Burst)
			assert.Equal(t, tc.expLimited, cfg.RateLimiter != nil)

			mu.Lock()
			defer mu.Unlock()
			if tc.expLog != "" {
				require.NotEmpty(t, logs)
				assert.Contains(t, logs[0], tc.expLog)
			}
			if tc.expNoWarn {
				for _, line := range logs {
					assert.NotContains(t, line, "WARNING:")
				}
			}
		})
	}

	t.Run("invalid limits return error", func(t *testing.T) {
		err := ConfigureRateLimits(t.Context(), logr.Discard(), &rest.Config{Host: "http://127.0.0.1:1"}, new(float32(0)), new(int32(10)))
		assert.Error(t, err)
	})
}

func TestIsolatedRESTConfigs(t *testing.T) {
	reconcilerLimiter := flowcontrol.NewTokenBucketRateLimiter(1, 1)
	limited := &rest.Config{Host: "https://apiserver.local", UserAgent: "cm", QPS: 1, Burst: 1, RateLimiter: reconcilerLimiter}

	leaderCfg := LeaderElectionRESTConfig(limited)
	assert.Equal(t, DefaultKubernetesAPIQPS, leaderCfg.QPS)
	assert.Equal(t, int(DefaultKubernetesAPIBurst), leaderCfg.Burst)
	assert.NotNil(t, leaderCfg.RateLimiter)
	assert.NotSame(t, limited.RateLimiter, leaderCfg.RateLimiter)
	assert.Same(t, reconcilerLimiter, limited.RateLimiter)

	eventCfg := EventRecordingRESTConfig(limited)
	assert.Equal(t, float32(1), eventCfg.QPS)
	assert.Equal(t, 1, eventCfg.Burst)
	assert.NotNil(t, eventCfg.RateLimiter)
	assert.NotSame(t, limited.RateLimiter, eventCfg.RateLimiter)

	unlimited := &rest.Config{Host: "https://apiserver.local", QPS: -1, Burst: -1}
	assert.NotNil(t, LeaderElectionRESTConfig(unlimited).RateLimiter)
	unlimEvent := EventRecordingRESTConfig(unlimited)
	assert.Equal(t, float32(-1), unlimEvent.QPS)
	assert.Nil(t, unlimEvent.RateLimiter)

	zeroEvent := EventRecordingRESTConfig(&rest.Config{Host: "https://apiserver.local"})
	assert.Equal(t, DefaultKubernetesAPIQPS, zeroEvent.QPS)
	assert.Equal(t, int(DefaultKubernetesAPIBurst), zeroEvent.Burst)
	assert.NotNil(t, zeroEvent.RateLimiter)
}

func TestIsAPFEnabled(t *testing.T) {
	cases := []struct {
		name    string
		header  string
		status  int
		enabled bool
	}{
		{"APF header present", "uid", http.StatusOK, true},
		{"no APF header", "", http.StatusOK, false},
		{"APF header with 500", "uid", http.StatusInternalServerError, true},
		{"no APF header with 404", "", http.StatusNotFound, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/livez/ping", r.URL.Path)
				assert.Equal(t, http.MethodHead, r.Method)
				if tc.header != "" {
					w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, tc.header)
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			enabled, err := IsAPFEnabled(t.Context(), &rest.Config{Host: srv.URL, UserAgent: "test-agent"})
			require.NoError(t, err)
			assert.Equal(t, tc.enabled, enabled)
		})
	}

	t.Run("invalid host", func(t *testing.T) {
		enabled, err := IsAPFEnabled(t.Context(), &rest.Config{Host: "://invalid"})
		assert.Error(t, err)
		assert.False(t, enabled)
	})

	t.Run("round trip error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		closedURL := srv.URL
		srv.Close()

		enabled, err := IsAPFEnabled(t.Context(), &rest.Config{Host: closedURL})
		assert.Error(t, err)
		assert.False(t, enabled)
	})
}
