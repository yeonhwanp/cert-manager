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

	// Ensure a single RateLimiter is preserved across reconciler Contexts.
	ctx1, err := ctxFactory.Build("test-1")
	require.NoError(t, err)
	ctx2, err := ctxFactory.Build("test-2")
	require.NoError(t, err)

	assert.NotNil(t, ctx1.RESTConfig.RateLimiter)
	assert.Same(t, ctx1.RESTConfig.RateLimiter, ctx2.RESTConfig.RateLimiter)

	// Ensure leader election gets its own private RateLimiter, never the shared reconciler bucket.
	leaderCtx, err := ctxFactory.BuildLeaderElection()
	require.NoError(t, err)
	assert.NotNil(t, leaderCtx.RESTConfig.RateLimiter)
	assert.NotSame(t, ctx1.RESTConfig.RateLimiter, leaderCtx.RESTConfig.RateLimiter)

	// Ensure the event recording sink gets its own RateLimiter, separate from both reconcilers and leader election.
	assert.NotNil(t, ctxFactory.eventRestConfig.RateLimiter)
	assert.NotSame(t, ctx1.RESTConfig.RateLimiter, ctxFactory.eventRestConfig.RateLimiter)
	assert.NotSame(t, leaderCtx.RESTConfig.RateLimiter, ctxFactory.eventRestConfig.RateLimiter)
}

func Test_NewContextFactory_RateLimiting(t *testing.T) {
	t.Run("explicit limits honored despite APF header and probe skipped", func(t *testing.T) {
		var probeCount atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			probeCount.Add(1)
			w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "apf-uid")
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
			APIServerHost:      server.URL,
			KubernetesAPIQPS:   new(float32(15)),
			KubernetesAPIBurst: new(int32(30)),
		})
		require.NoError(t, err)
		assert.Equal(t, int32(0), probeCount.Load())

		reconcilerCtx, err := ctxFactory.Build("reconciler")
		require.NoError(t, err)
		assert.Equal(t, float32(15), reconcilerCtx.RESTConfig.QPS)
		assert.Equal(t, 30, reconcilerCtx.RESTConfig.Burst)
		assert.NotNil(t, reconcilerCtx.RESTConfig.RateLimiter)

		leaderCtx, err := ctxFactory.BuildLeaderElection()
		require.NoError(t, err)
		assert.NotNil(t, leaderCtx.RESTConfig.RateLimiter)
		assert.NotSame(t, reconcilerCtx.RESTConfig.RateLimiter, leaderCtx.RESTConfig.RateLimiter)
	})

	t.Run("explicit -1 disables rate limiting despite no APF header and probe skipped", func(t *testing.T) {
		var probeCount atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			probeCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
			APIServerHost:      server.URL,
			KubernetesAPIQPS:   new(float32(-1)),
			KubernetesAPIBurst: new(int32(-1)),
		})
		require.NoError(t, err)
		assert.Equal(t, int32(0), probeCount.Load())

		reconcilerCtx, err := ctxFactory.Build("reconciler")
		require.NoError(t, err)
		assert.Equal(t, float32(-1), reconcilerCtx.RESTConfig.QPS)
		assert.Equal(t, -1, reconcilerCtx.RESTConfig.Burst)
		assert.Nil(t, reconcilerCtx.RESTConfig.RateLimiter)

		leaderCtx, err := ctxFactory.BuildLeaderElection()
		require.NoError(t, err)
		assert.NotNil(t, leaderCtx.RESTConfig.RateLimiter)
		assert.Nil(t, ctxFactory.eventRestConfig.RateLimiter)
	})

	t.Run("unset options disable rate limiting when APF header is present", func(t *testing.T) {
		var probeCount atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			assert.Equal(t, "/livez/ping", req.URL.Path)
			assert.Equal(t, http.MethodHead, req.Method)
			probeCount.Add(1)
			w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "apf-uid")
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
			APIServerHost: server.URL,
		})
		require.NoError(t, err)
		assert.Equal(t, int32(1), probeCount.Load())

		reconcilerCtx, err := ctxFactory.Build("reconciler")
		require.NoError(t, err)
		assert.Equal(t, float32(-1), reconcilerCtx.RESTConfig.QPS)
		assert.Equal(t, -1, reconcilerCtx.RESTConfig.Burst)
		assert.Nil(t, reconcilerCtx.RESTConfig.RateLimiter)

		leaderCtx, err := ctxFactory.BuildLeaderElection()
		require.NoError(t, err)
		assert.NotNil(t, leaderCtx.RESTConfig.RateLimiter)
	})

	t.Run("unset options fall back to 20/50 when APF header is absent", func(t *testing.T) {
		var probeCount atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			probeCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
			APIServerHost: server.URL,
		})
		require.NoError(t, err)
		assert.Equal(t, int32(1), probeCount.Load())

		reconcilerCtx, err := ctxFactory.Build("reconciler")
		require.NoError(t, err)
		assert.Equal(t, float32(20), reconcilerCtx.RESTConfig.QPS)
		assert.Equal(t, 50, reconcilerCtx.RESTConfig.Burst)
		assert.NotNil(t, reconcilerCtx.RESTConfig.RateLimiter)

		leaderCtx, err := ctxFactory.BuildLeaderElection()
		require.NoError(t, err)
		assert.NotNil(t, leaderCtx.RESTConfig.RateLimiter)
		assert.NotSame(t, reconcilerCtx.RESTConfig.RateLimiter, leaderCtx.RESTConfig.RateLimiter)
		assert.NotSame(t, reconcilerCtx.RESTConfig.RateLimiter, ctxFactory.eventRestConfig.RateLimiter)
	})

	t.Run("invalid rate limits return an error", func(t *testing.T) {
		_, err := NewContextFactory(t.Context(), ContextOptions{
			APIServerHost:    "http://127.0.0.1:1",
			KubernetesAPIQPS: new(float32(10)),
		})
		assert.Error(t, err)
	})
}
