/*
Copyright 2020 The cert-manager Authors.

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

package controller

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
	flowcontrolapi "k8s.io/api/flowcontrol/v1"
	"k8s.io/client-go/rest"

	"github.com/cert-manager/cert-manager/internal/kube"
)

func Test_NewContextFactory(t *testing.T) {
	ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
		APIServerHost:      "localhost:8443",
		KubernetesAPIQPS:   new(float32(10)),
		KubernetesAPIBurst: new(int32(10)),
	})
	assert.NoError(t, err)

	// Ensure a single RateLimiter is preserved across Contexts.
	ctx1, err := ctxFactory.Build("test-1")
	assert.NoError(t, err)
	ctx2, err := ctxFactory.Build("test-2")
	assert.NoError(t, err)

	assert.NotNil(t, ctx1.RESTConfig.RateLimiter)
	assert.Same(t, ctx1.RESTConfig.RateLimiter, ctx2.RESTConfig.RateLimiter)
}

func Test_NewContextFactory_RateLimits(t *testing.T) {
	closed := httptest.NewServer(nil)
	closed.Close()
	for name, tc := range map[string]struct {
		apf      *bool // nil means the AP&F probe fails
		qps      *float32
		burst    *int32
		expQPS   float32
		expBurst int
		expLog   string
	}{
		"unset, AP&F enabled":        {apf: new(true), expQPS: -1, expBurst: -1},
		"unset, AP&F disabled":       {apf: new(false), expQPS: 20, expBurst: 50, expLog: "API Priority and Fairness is not enabled"},
		"unset, probe fails":         {expQPS: 20, expBurst: 50, expLog: "Failed to determine whether API Priority and Fairness is enabled"},
		"explicit, AP&F enabled":     {apf: new(true), qps: new(float32(10)), burst: new(int32(20)), expQPS: 10, expBurst: 20},
		"explicit, AP&F disabled":    {apf: new(false), qps: new(float32(10)), burst: new(int32(20)), expQPS: 10, expBurst: 20},
		"explicit, probe fails":      {qps: new(float32(10)), burst: new(int32(20)), expQPS: 10, expBurst: 20},
		"explicit low QPS":           {apf: new(true), qps: new(float32(1)), burst: new(int32(1)), expQPS: 1, expBurst: 1, expLog: "kubernetesAPIQPS is very low"},
		"explicit -1, AP&F enabled":  {apf: new(true), qps: new(float32(-1)), burst: new(int32(-1)), expQPS: -1, expBurst: -1},
		"explicit -1, AP&F disabled": {apf: new(false), qps: new(float32(-1)), burst: new(int32(-1)), expQPS: -1, expBurst: -1},
		"explicit -1, probe fails":   {qps: new(float32(-1)), burst: new(int32(-1)), expQPS: -1, expBurst: -1},
	} {
		t.Run(name, func(t *testing.T) {
			var probes atomic.Int32
			host := closed.URL
			if tc.apf != nil {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					probes.Add(1)
					if *tc.apf {
						w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "unused-uuid")
					}
				}))
				defer server.Close()
				host = server.URL
			}
			var logs strings.Builder
			ctx := logr.NewContext(t.Context(), funcr.New(func(_, args string) { logs.WriteString(args) }, funcr.Options{}))

			ctxFactory, err := NewContextFactory(ctx, ContextOptions{APIServerHost: host, KubernetesAPIQPS: tc.qps, KubernetesAPIBurst: tc.burst})
			assert.NoError(t, err)
			c, err := ctxFactory.Build("test")
			assert.NoError(t, err)

			limited := tc.expQPS > 0
			assert.Equal(t, tc.expQPS, c.RESTConfig.QPS)
			assert.Equal(t, tc.expBurst, c.RESTConfig.Burst)
			assert.Equal(t, limited, c.RESTConfig.RateLimiter != nil)
			assert.Equal(t, limited, ctxFactory.eventRateLimiter != nil)
			if limited {
				assert.NotSame(t, c.RESTConfig.RateLimiter, ctxFactory.eventRateLimiter)
			}
			leaderConfig := kube.LeaderElectionRESTConfig(c.RESTConfig)
			assert.Equal(t, float32(-1), leaderConfig.QPS)
			assert.Nil(t, leaderConfig.RateLimiter)
			if tc.qps != nil {
				assert.Zero(t, probes.Load(), "explicit limits must not probe AP&F")
			}
			if tc.expLog == "" {
				assert.Empty(t, logs.String())
			} else {
				assert.Contains(t, logs.String(), tc.expLog)
			}
		})
	}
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

			enabled, err := kube.IsAPFEnabled(ctx, &rest.Config{Host: server.URL})
			assert.NoError(t, err)
			assert.Equal(t, tc.expectedEnabled, enabled)
		})
	}
}

func Test_isAPFEnabled_invalidHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	enabled, err := kube.IsAPFEnabled(ctx, &rest.Config{Host: "://invalid"})
	assert.Error(t, err)
	assert.False(t, enabled)
}
