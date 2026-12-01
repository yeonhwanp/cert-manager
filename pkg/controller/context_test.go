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
	assert.NoError(t, err)

	// Ensure a single RateLimiter is preserved across Contexts.
	ctx1, err := ctxFactory.Build("test-1")
	assert.NoError(t, err)
	ctx2, err := ctxFactory.Build("test-2")
	assert.NoError(t, err)

	assert.NotNil(t, ctx1.RESTConfig.RateLimiter)
	assert.Same(t, ctx1.RESTConfig.RateLimiter, ctx2.RESTConfig.RateLimiter)
}

func Test_NewContextFactory_explicitRateLimitsWithAPF(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "unused-uuid")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
		APIServerHost:      server.URL,
		KubernetesAPIQPS:   new(float32(7)),
		KubernetesAPIBurst: new(int32(30)),
	})
	require.NoError(t, err)

	ctx, err := ctxFactory.Build("test")
	require.NoError(t, err)

	assert.Equal(t, float32(7), ctx.RESTConfig.QPS)
	assert.Equal(t, 30, ctx.RESTConfig.Burst)
	require.NotNil(t, ctx.RESTConfig.RateLimiter)
	assert.Equal(t, float32(7), ctx.RESTConfig.RateLimiter.QPS())
}

func Test_NewContextFactory_unsetRateLimitsWithAPF(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "unused-uuid")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
		APIServerHost: server.URL,
	})
	require.NoError(t, err)

	ctx, err := ctxFactory.Build("test")
	require.NoError(t, err)

	assert.Equal(t, float32(-1), ctx.RESTConfig.QPS)
	assert.Equal(t, -1, ctx.RESTConfig.Burst)
	assert.Nil(t, ctx.RESTConfig.RateLimiter)
}

func Test_NewContextFactory_invalidRateLimits(t *testing.T) {
	_, err := NewContextFactory(t.Context(), ContextOptions{
		APIServerHost:    "localhost:8443",
		KubernetesAPIQPS: new(float32(10)),
	})

	assert.ErrorContains(t, err, "kubernetesAPIBurst: Required value")
}

func Test_ContextFactory_separateRateLimiters(t *testing.T) {
	ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
		APIServerHost:      "localhost:8443",
		KubernetesAPIQPS:   new(float32(10)),
		KubernetesAPIBurst: new(int32(10)),
	})
	require.NoError(t, err)

	ctx, err := ctxFactory.Build("test")
	require.NoError(t, err)
	reconcilerLimiter := ctx.Client.CoreV1().RESTClient().GetRateLimiter()
	require.NotNil(t, reconcilerLimiter)

	// Event recording has its own rate limiter, shared by all events clients.
	eventsClient1, err := ctxFactory.eventsClient("test-1")
	require.NoError(t, err)
	eventsClient2, err := ctxFactory.eventsClient("test-2")
	require.NoError(t, err)
	eventsLimiter := eventsClient1.RESTClient().GetRateLimiter()
	require.NotNil(t, eventsLimiter)
	assert.NotSame(t, reconcilerLimiter, eventsLimiter)
	assert.Same(t, eventsLimiter, eventsClient2.RESTClient().GetRateLimiter())
	assert.Equal(t, float32(10), eventsLimiter.QPS())

	// Leader election is not rate limited on the client side.
	leaderElectionClient, err := ctxFactory.LeaderElectionClient()
	require.NoError(t, err)
	assert.Nil(t, leaderElectionClient.CoordinationV1().RESTClient().GetRateLimiter())
	assert.Nil(t, leaderElectionClient.CoreV1().RESTClient().GetRateLimiter())
}
