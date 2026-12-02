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
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	flowcontrolapi "k8s.io/api/flowcontrol/v1"
)

func Test_NewContextFactory(t *testing.T) {
	ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
		APIServerHost:      "localhost:8443",
		KubernetesAPIQPS:   new(float32(10)),
		KubernetesAPIBurst: new(int32(10)),
	})
	require.NoError(t, err)

	// Reconciler contexts share one RateLimiter; leader election and event recording get separate budgets.
	ctx1, err := ctxFactory.Build("test-1")
	require.NoError(t, err)
	ctx2, err := ctxFactory.Build("test-2")
	require.NoError(t, err)
	leaderCtx, err := ctxFactory.BuildLeaderElection()
	require.NoError(t, err)

	assert.NotNil(t, ctx1.RESTConfig.RateLimiter)
	assert.Same(t, ctx1.RESTConfig.RateLimiter, ctx2.RESTConfig.RateLimiter)
	assert.NotNil(t, leaderCtx.RESTConfig.RateLimiter)
	assert.NotSame(t, ctx1.RESTConfig.RateLimiter, leaderCtx.RESTConfig.RateLimiter)
	assert.NotNil(t, ctxFactory.eventRestConfig.RateLimiter)
	assert.NotSame(t, ctx1.RESTConfig.RateLimiter, ctxFactory.eventRestConfig.RateLimiter)
	assert.NotSame(t, leaderCtx.RESTConfig.RateLimiter, ctxFactory.eventRestConfig.RateLimiter)
}

func Test_NewContextFactory_RateLimiting(t *testing.T) {
	cases := []struct {
		name      string
		apf       bool
		qps       *float32
		burst     *int32
		expQPS    float32
		expBurst  int
		expProbes int32
		expErr    bool
	}{
		{name: "explicit honored despite APF", apf: true, qps: new(float32(15)), burst: new(int32(30)), expQPS: 15, expBurst: 30},
		{name: "explicit -1 without APF", apf: false, qps: new(float32(-1)), burst: new(int32(-1)), expQPS: -1, expBurst: -1},
		{name: "unset with APF", apf: true, expQPS: -1, expBurst: -1, expProbes: 1},
		{name: "unset without APF falls back to 20/50", apf: false, expQPS: 20, expBurst: 50, expProbes: 1},
		{name: "invalid half-set rejected", qps: new(float32(10)), expErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var probes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				probes.Add(1)
				if tc.apf {
					w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "apf-uid")
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
				APIServerHost:      srv.URL,
				KubernetesAPIQPS:   tc.qps,
				KubernetesAPIBurst: tc.burst,
			})
			if tc.expErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expProbes, probes.Load())

			reconcilerCtx, err := ctxFactory.Build("reconciler")
			require.NoError(t, err)
			leaderCtx, err := ctxFactory.BuildLeaderElection()
			require.NoError(t, err)

			assert.Equal(t, tc.expQPS, reconcilerCtx.RESTConfig.QPS)
			assert.Equal(t, tc.expBurst, reconcilerCtx.RESTConfig.Burst)
			assert.NotNil(t, leaderCtx.RESTConfig.RateLimiter)
			if tc.expQPS < 0 {
				assert.Nil(t, reconcilerCtx.RESTConfig.RateLimiter)
				assert.Nil(t, ctxFactory.eventRestConfig.RateLimiter)
			} else {
				assert.NotNil(t, reconcilerCtx.RESTConfig.RateLimiter)
				assert.NotSame(t, reconcilerCtx.RESTConfig.RateLimiter, leaderCtx.RESTConfig.RateLimiter)
				assert.NotSame(t, reconcilerCtx.RESTConfig.RateLimiter, ctxFactory.eventRestConfig.RateLimiter)
			}
		})
	}
}
