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
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	flowcontrolapi "k8s.io/api/flowcontrol/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/flowcontrol"
)

func TestResolveRateLimits(t *testing.T) {
	probeErr := errors.New("connection refused")

	type probeCase struct {
		name       string
		apfEnabled bool
		err        error
	}

	probeCases := []probeCase{
		{name: "APF detected", apfEnabled: true},
		{name: "APF not detected", apfEnabled: false},
		{name: "probe error", err: probeErr},
	}

	t.Run("unset (Auto)", func(t *testing.T) {
		for _, pc := range probeCases {
			t.Run(pc.name, func(t *testing.T) {
				var probeCalls int
				res, err := ResolveRateLimits(nil, nil, func() (bool, error) {
					probeCalls++
					return pc.apfEnabled, pc.err
				})
				require.NoError(t, err)
				assert.Equal(t, 1, probeCalls)

				switch {
				case pc.err != nil:
					assert.Equal(t, RateLimitReasonAutoAPFProbeFailed, res.Reason)
					assert.ErrorIs(t, res.ProbeErr, probeErr)
					assert.False(t, res.Limits.Unlimited())
					assert.Equal(t, RateLimits{QPS: 20, Burst: 50}, res.Limits)
				case pc.apfEnabled:
					assert.Equal(t, RateLimitReasonAutoAPFEnabled, res.Reason)
					assert.NoError(t, res.ProbeErr)
					assert.True(t, res.Limits.Unlimited())
					assert.Equal(t, RateLimits{QPS: -1, Burst: -1}, res.Limits)
				default:
					assert.Equal(t, RateLimitReasonAutoAPFDisabled, res.Reason)
					assert.NoError(t, res.ProbeErr)
					assert.False(t, res.Limits.Unlimited())
					assert.Equal(t, RateLimits{QPS: 20, Burst: 50}, res.Limits)
				}
			})
		}
	})

	t.Run("explicit numeric limits", func(t *testing.T) {
		for _, pc := range probeCases {
			t.Run(pc.name, func(t *testing.T) {
				var probeCalls int
				res, err := ResolveRateLimits(new(float32(10.5)), new(int32(25)), func() (bool, error) {
					probeCalls++
					return pc.apfEnabled, pc.err
				})
				require.NoError(t, err)
				assert.Equal(t, 0, probeCalls, "AP&F probe must not be consulted when limits are explicitly set")
				assert.Equal(t, RateLimitReasonExplicit, res.Reason)
				assert.NoError(t, res.ProbeErr)
				assert.False(t, res.Limits.Unlimited())
				assert.Equal(t, RateLimits{QPS: 10.5, Burst: 25}, res.Limits)
			})
		}
	})

	t.Run("explicit -1 (unlimited)", func(t *testing.T) {
		for _, pc := range probeCases {
			t.Run(pc.name, func(t *testing.T) {
				var probeCalls int
				res, err := ResolveRateLimits(new(float32(-1)), new(int32(-1)), func() (bool, error) {
					probeCalls++
					return pc.apfEnabled, pc.err
				})
				require.NoError(t, err)
				assert.Equal(t, 0, probeCalls, "AP&F probe must not be consulted when limits are explicitly -1")
				assert.Equal(t, RateLimitReasonExplicitDisabled, res.Reason)
				assert.NoError(t, res.ProbeErr)
				assert.True(t, res.Limits.Unlimited())
				assert.Equal(t, RateLimits{QPS: -1, Burst: -1}, res.Limits)
			})
		}
	})

	t.Run("invalid configurations rejected without probing", func(t *testing.T) {
		invalidCases := []struct {
			name  string
			qps   *float32
			burst *int32
		}{
			{name: "only qps set", qps: new(float32(20)), burst: nil},
			{name: "only burst set", qps: nil, burst: new(int32(50))},
			{name: "zero values", qps: new(float32(0)), burst: new(int32(0))},
			{name: "fractional negative qps", qps: new(float32(-0.5)), burst: new(int32(10))},
			{name: "burst lower than qps", qps: new(float32(20)), burst: new(int32(10))},
			{name: "qps -1 with positive burst", qps: new(float32(-1)), burst: new(int32(10))},
			{name: "positive qps with burst -1", qps: new(float32(10)), burst: new(int32(-1))},
			{name: "NaN qps", qps: new(float32(math.NaN())), burst: new(int32(10))},
			{name: "Inf qps", qps: new(float32(math.Inf(1))), burst: new(int32(10))},
		}

		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				var probeCalls int
				_, err := ResolveRateLimits(tc.qps, tc.burst, func() (bool, error) {
					probeCalls++
					return true, nil
				})
				assert.Error(t, err)
				assert.Equal(t, 0, probeCalls)
			})
		}
	})
}

func TestConfigureRateLimits(t *testing.T) {
	newCapturingLogger := func() (logr.Logger, *[]string, *sync.Mutex) {
		var mu sync.Mutex
		var messages []string
		logger := funcr.New(func(prefix, args string) {
			mu.Lock()
			defer mu.Unlock()
			messages = append(messages, args)
		}, funcr.Options{Verbosity: 2})
		return logger, &messages, &mu
	}

	t.Run("auto with APF enabled disables client-side rate limiting", func(t *testing.T) {
		var probeCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probeCount.Add(1)
			w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "flow-uid")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cfg := &rest.Config{
			Host:        srv.URL,
			QPS:         10,
			Burst:       20,
			RateLimiter: flowcontrol.NewTokenBucketRateLimiter(10, 20),
		}
		logger, _, _ := newCapturingLogger()

		err := ConfigureRateLimits(t.Context(), logger, cfg, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, int32(1), probeCount.Load())
		assert.Equal(t, float32(-1), cfg.QPS)
		assert.Equal(t, -1, cfg.Burst)
		assert.Nil(t, cfg.RateLimiter)
	})

	t.Run("auto with APF disabled falls back to 20/50 even if config started at -1", func(t *testing.T) {
		var probeCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probeCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cfg := &rest.Config{Host: srv.URL, QPS: -1}
		logger, messages, mu := newCapturingLogger()

		err := ConfigureRateLimits(t.Context(), logger, cfg, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, int32(1), probeCount.Load())
		assert.Equal(t, float32(20), cfg.QPS)
		assert.Equal(t, 50, cfg.Burst)
		assert.NotNil(t, cfg.RateLimiter)

		mu.Lock()
		defer mu.Unlock()
		assert.NotEmpty(t, *messages)
		assert.Contains(t, (*messages)[0], "falling back to client-side rate limiting")
	})

	t.Run("auto with probe error logs error and falls back to 20/50", func(t *testing.T) {
		cfg := &rest.Config{Host: "://invalid"}
		logger, messages, mu := newCapturingLogger()

		err := ConfigureRateLimits(t.Context(), logger, cfg, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, float32(20), cfg.QPS)
		assert.Equal(t, 50, cfg.Burst)
		assert.NotNil(t, cfg.RateLimiter)

		mu.Lock()
		defer mu.Unlock()
		assert.NotEmpty(t, *messages)
		assert.Contains(t, (*messages)[0], "Failed to determine whether API Priority and Fairness is enabled")
	})

	t.Run("explicit limits are honored despite APF header and skip probe", func(t *testing.T) {
		var probeCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probeCount.Add(1)
			w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "flow-uid")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cfg := &rest.Config{Host: srv.URL}
		logger, messages, mu := newCapturingLogger()

		err := ConfigureRateLimits(t.Context(), logger, cfg, new(float32(20)), new(int32(50)))
		require.NoError(t, err)
		assert.Equal(t, int32(0), probeCount.Load())
		assert.Equal(t, float32(20), cfg.QPS)
		assert.Equal(t, 50, cfg.Burst)
		assert.NotNil(t, cfg.RateLimiter)

		mu.Lock()
		defer mu.Unlock()
		for _, m := range *messages {
			assert.NotContains(t, m, "WARNING:")
		}
	})

	t.Run("explicit low QPS logs startup warning", func(t *testing.T) {
		cfg := &rest.Config{Host: "http://127.0.0.1:1"}
		logger, messages, mu := newCapturingLogger()

		err := ConfigureRateLimits(t.Context(), logger, cfg, new(float32(4)), new(int32(10)))
		require.NoError(t, err)
		assert.Equal(t, float32(4), cfg.QPS)
		assert.Equal(t, 10, cfg.Burst)
		assert.NotNil(t, cfg.RateLimiter)

		mu.Lock()
		defer mu.Unlock()
		require.NotEmpty(t, *messages)
		assert.Contains(t, (*messages)[0], "WARNING:")
	})

	t.Run("explicit -1 disables rate limiting without probing", func(t *testing.T) {
		var probeCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probeCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cfg := &rest.Config{
			Host:        srv.URL,
			QPS:         10,
			Burst:       20,
			RateLimiter: flowcontrol.NewTokenBucketRateLimiter(10, 20),
		}
		logger, _, _ := newCapturingLogger()

		err := ConfigureRateLimits(t.Context(), logger, cfg, new(float32(-1)), new(int32(-1)))
		require.NoError(t, err)
		assert.Equal(t, int32(0), probeCount.Load())
		assert.Equal(t, float32(-1), cfg.QPS)
		assert.Equal(t, -1, cfg.Burst)
		assert.Nil(t, cfg.RateLimiter)
	})

	t.Run("invalid limits return error", func(t *testing.T) {
		cfg := &rest.Config{Host: "http://127.0.0.1:1"}
		err := ConfigureRateLimits(t.Context(), logr.Discard(), cfg, new(float32(0)), new(int32(10)))
		assert.Error(t, err)
	})
}

func TestLeaderElectionRESTConfig(t *testing.T) {
	t.Run("replaces shared reconciler limiter with private budget", func(t *testing.T) {
		reconcilerLimiter := flowcontrol.NewTokenBucketRateLimiter(1, 1)
		base := &rest.Config{
			Host:        "https://apiserver.local",
			UserAgent:   "cert-manager-controller",
			QPS:         1,
			Burst:       1,
			RateLimiter: reconcilerLimiter,
		}

		leaderCfg := LeaderElectionRESTConfig(base)
		assert.Equal(t, base.Host, leaderCfg.Host)
		assert.Equal(t, base.UserAgent, leaderCfg.UserAgent)
		assert.Equal(t, DefaultLeaderElectionQPS, leaderCfg.QPS)
		assert.Equal(t, int(DefaultLeaderElectionBurst), leaderCfg.Burst)
		assert.NotNil(t, leaderCfg.RateLimiter)
		assert.NotSame(t, base.RateLimiter, leaderCfg.RateLimiter)

		// Base config must remain untouched.
		assert.Equal(t, float32(1), base.QPS)
		assert.Equal(t, 1, base.Burst)
		assert.Same(t, reconcilerLimiter, base.RateLimiter)
	})

	t.Run("gets private budget when base is unlimited", func(t *testing.T) {
		base := &rest.Config{
			Host:        "https://apiserver.local",
			QPS:         -1,
			Burst:       -1,
			RateLimiter: nil,
		}

		leaderCfg := LeaderElectionRESTConfig(base)
		assert.Equal(t, DefaultLeaderElectionQPS, leaderCfg.QPS)
		assert.Equal(t, int(DefaultLeaderElectionBurst), leaderCfg.Burst)
		assert.NotNil(t, leaderCfg.RateLimiter)
		assert.Nil(t, base.RateLimiter)
	})
}

func TestEventRecordingRESTConfig(t *testing.T) {
	t.Run("gets independent limiter when base is limited", func(t *testing.T) {
		reconcilerLimiter := flowcontrol.NewTokenBucketRateLimiter(10, 20)
		base := &rest.Config{
			Host:        "https://apiserver.local",
			QPS:         10,
			Burst:       20,
			RateLimiter: reconcilerLimiter,
		}

		eventCfg := EventRecordingRESTConfig(base)
		assert.Equal(t, float32(10), eventCfg.QPS)
		assert.Equal(t, 20, eventCfg.Burst)
		assert.NotNil(t, eventCfg.RateLimiter)
		assert.NotSame(t, base.RateLimiter, eventCfg.RateLimiter)
		assert.Same(t, reconcilerLimiter, base.RateLimiter)
	})

	t.Run("remains unlimited when base is unlimited", func(t *testing.T) {
		base := &rest.Config{
			Host:        "https://apiserver.local",
			QPS:         -1,
			Burst:       -1,
			RateLimiter: nil,
		}

		eventCfg := EventRecordingRESTConfig(base)
		assert.Equal(t, float32(-1), eventCfg.QPS)
		assert.Equal(t, -1, eventCfg.Burst)
		assert.Nil(t, eventCfg.RateLimiter)
	})

	t.Run("uses fallback defaults when base has zero limits", func(t *testing.T) {
		base := &rest.Config{Host: "https://apiserver.local"}

		eventCfg := EventRecordingRESTConfig(base)
		assert.Equal(t, DefaultKubernetesAPIQPS, eventCfg.QPS)
		assert.Equal(t, int(DefaultKubernetesAPIBurst), eventCfg.Burst)
		assert.NotNil(t, eventCfg.RateLimiter)
	})
}

func TestIsAPFEnabled(t *testing.T) {
	testCases := []struct {
		name            string
		responseHeaders map[string]string
		statusCode      int
		expectedEnabled bool
	}{
		{
			name: "APF header present indicates enabled",
			responseHeaders: map[string]string{
				flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID: "unused-uuid",
			},
			statusCode:      http.StatusOK,
			expectedEnabled: true,
		},
		{
			name:            "no APF header indicates disabled",
			statusCode:      http.StatusOK,
			expectedEnabled: false,
		},
		{
			name: "APF header present with non-200 status still indicates enabled",
			responseHeaders: map[string]string{
				flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID: "unused-uuid",
			},
			statusCode:      http.StatusInternalServerError,
			expectedEnabled: true,
		},
		{
			name:            "no APF header with non-200 status indicates disabled",
			statusCode:      http.StatusNotFound,
			expectedEnabled: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				assert.Equal(t, "/livez/ping", req.URL.Path)
				assert.Equal(t, http.MethodHead, req.Method)
				for k, v := range tc.responseHeaders {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.statusCode)
			}))
			defer server.Close()

			enabled, err := IsAPFEnabled(ctx, &rest.Config{Host: server.URL, UserAgent: "test-agent"})
			assert.NoError(t, err)
			assert.Equal(t, tc.expectedEnabled, enabled)
		})
	}
}

func TestIsAPFEnabled_invalidHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	enabled, err := IsAPFEnabled(ctx, &rest.Config{Host: "://invalid"})
	assert.Error(t, err)
	assert.False(t, enabled)
}

func TestIsAPFEnabled_roundTripError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := server.URL
	server.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	enabled, err := IsAPFEnabled(ctx, &rest.Config{Host: closedURL})
	assert.Error(t, err)
	assert.False(t, enabled)
}
