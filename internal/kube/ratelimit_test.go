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
	"net/http"
	"net/http/httptest"
	"strings"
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

type apfProbeResult int

const (
	apfHeaderPresent apfProbeResult = iota
	apfHeaderAbsent
	apfProbeFails
)

func TestConfigureRateLimits(t *testing.T) {
	tests := []struct {
		name           string
		qps            *float32
		burst          *int32
		probeResult    apfProbeResult
		expectedQPS    float32
		expectedBurst  int
		expectedProbes int32
	}{
		{
			name:           "unset with AP&F detected disables rate limiting",
			probeResult:    apfHeaderPresent,
			expectedQPS:    -1,
			expectedBurst:  -1,
			expectedProbes: 1,
		},
		{
			name:           "unset without AP&F falls back to 20 QPS and burst of 50",
			probeResult:    apfHeaderAbsent,
			expectedQPS:    20,
			expectedBurst:  50,
			expectedProbes: 1,
		},
		{
			name:          "unset with failed probe falls back to 20 QPS and burst of 50",
			probeResult:   apfProbeFails,
			expectedQPS:   20,
			expectedBurst: 50,
		},
		{
			name:          "explicit values are honored with AP&F detected",
			qps:           new(float32(7)),
			burst:         new(int32(30)),
			probeResult:   apfHeaderPresent,
			expectedQPS:   7,
			expectedBurst: 30,
		},
		{
			name:          "explicit values are honored without AP&F",
			qps:           new(float32(7)),
			burst:         new(int32(30)),
			probeResult:   apfHeaderAbsent,
			expectedQPS:   7,
			expectedBurst: 30,
		},
		{
			name:          "explicit values are honored with failed probe",
			qps:           new(float32(7)),
			burst:         new(int32(30)),
			probeResult:   apfProbeFails,
			expectedQPS:   7,
			expectedBurst: 30,
		},
		{
			name:          "explicit -1 disables rate limiting with AP&F detected",
			qps:           new(float32(-1)),
			burst:         new(int32(-1)),
			probeResult:   apfHeaderPresent,
			expectedQPS:   -1,
			expectedBurst: -1,
		},
		{
			name:          "explicit -1 disables rate limiting without AP&F",
			qps:           new(float32(-1)),
			burst:         new(int32(-1)),
			probeResult:   apfHeaderAbsent,
			expectedQPS:   -1,
			expectedBurst: -1,
		},
		{
			name:          "explicit -1 disables rate limiting with failed probe",
			qps:           new(float32(-1)),
			burst:         new(int32(-1)),
			probeResult:   apfProbeFails,
			expectedQPS:   -1,
			expectedBurst: -1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var probes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				probes.Add(1)
				assert.Equal(t, http.MethodHead, req.Method)
				assert.Equal(t, "/livez/ping", req.URL.Path)
				if tc.probeResult == apfHeaderPresent {
					w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "unused-uuid")
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			if tc.probeResult == apfProbeFails {
				server.Close()
			}

			restConfig := &rest.Config{Host: server.URL}
			err := ConfigureRateLimits(t.Context(), restConfig, tc.qps, tc.burst)
			require.NoError(t, err)

			assert.Equal(t, tc.expectedQPS, restConfig.QPS)
			assert.Equal(t, tc.expectedBurst, restConfig.Burst)
			if tc.expectedQPS > 0 {
				require.NotNil(t, restConfig.RateLimiter)
				assert.Equal(t, tc.expectedQPS, restConfig.RateLimiter.QPS())
			} else {
				assert.Nil(t, restConfig.RateLimiter)
			}
			assert.Equal(t, tc.expectedProbes, probes.Load())
		})
	}
}

func TestConfigureRateLimitsWarnsAboutLowQPS(t *testing.T) {
	tests := []struct {
		name          string
		qps           float32
		burst         int32
		expectWarning bool
	}{
		{
			name:          "QPS below the client-go default",
			qps:           2,
			burst:         2,
			expectWarning: true,
		},
		{
			name:  "QPS at the client-go default",
			qps:   5,
			burst: 10,
		},
		{
			name:  "unlimited",
			qps:   -1,
			burst: -1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logLines []string
			log := funcr.New(func(prefix, args string) {
				logLines = append(logLines, args)
			}, funcr.Options{Verbosity: 1})
			ctx := logr.NewContext(t.Context(), log)

			err := ConfigureRateLimits(ctx, &rest.Config{Host: "https://unused.example"}, &tc.qps, &tc.burst)
			require.NoError(t, err)

			const warning = "Kubernetes API QPS is configured below the client-go default"
			if tc.expectWarning {
				assert.Contains(t, strings.Join(logLines, "\n"), warning)
			} else {
				assert.NotContains(t, strings.Join(logLines, "\n"), warning)
			}
		})
	}
}

func TestConfigureRateLimitsRejectsInvalidValues(t *testing.T) {
	restConfig := &rest.Config{Host: "https://unused.example"}

	err := ConfigureRateLimits(t.Context(), restConfig, new(float32(20)), nil)

	require.ErrorContains(t, err, "kubernetesAPIBurst: Required value: must be set when kubernetesAPIQPS is set")
	assert.Nil(t, restConfig.RateLimiter)
}

func TestWithPrivateRateLimiter(t *testing.T) {
	limiter := flowcontrol.NewTokenBucketRateLimiter(7, 30)
	restConfig := &rest.Config{Host: "https://example.com", QPS: 7, Burst: 30, RateLimiter: limiter}

	private := WithPrivateRateLimiter(restConfig)

	require.NotNil(t, private.RateLimiter)
	assert.NotSame(t, limiter, private.RateLimiter)
	assert.Equal(t, float32(7), private.RateLimiter.QPS())
	assert.Equal(t, float32(7), private.QPS)
	assert.Equal(t, 30, private.Burst)
	assert.Equal(t, "https://example.com", private.Host)
	assert.Same(t, limiter, restConfig.RateLimiter)
}

func TestWithPrivateRateLimiterWithoutLimit(t *testing.T) {
	restConfig := &rest.Config{Host: "https://example.com", QPS: -1, Burst: -1}

	private := WithPrivateRateLimiter(restConfig)

	assert.Nil(t, private.RateLimiter)
	assert.Equal(t, float32(-1), private.QPS)
	assert.Equal(t, -1, private.Burst)
}

func TestWithoutRateLimiter(t *testing.T) {
	limiter := flowcontrol.NewTokenBucketRateLimiter(7, 30)
	restConfig := &rest.Config{Host: "https://example.com", QPS: 7, Burst: 30, RateLimiter: limiter}

	unlimited := WithoutRateLimiter(restConfig)

	assert.Nil(t, unlimited.RateLimiter)
	assert.Equal(t, float32(-1), unlimited.QPS)
	assert.Equal(t, -1, unlimited.Burst)
	assert.Equal(t, "https://example.com", unlimited.Host)
	assert.Same(t, limiter, restConfig.RateLimiter)
	assert.Equal(t, float32(7), restConfig.QPS)
}

func Test_isAPFEnabled(t *testing.T) {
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

			enabled, err := isAPFEnabled(ctx, &rest.Config{Host: server.URL})
			assert.NoError(t, err)
			assert.Equal(t, tc.expectedEnabled, enabled)
		})
	}
}

func Test_isAPFEnabled_invalidHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	enabled, err := isAPFEnabled(ctx, &rest.Config{Host: "://invalid"})
	assert.Error(t, err)
	assert.False(t, enabled)
}
