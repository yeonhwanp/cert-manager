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

package ratelimiting

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	controllerpkg "github.com/cert-manager/cert-manager/pkg/controller"
	"github.com/cert-manager/cert-manager/test/apiserver"
)

// writeKubeconfig starts a control plane and returns the path of a kubeconfig
// for a cluster admin. The envtest API server has API Priority and Fairness
// enabled.
func writeKubeconfig(t *testing.T) string {
	env, stopControlPlane := apiserver.RunBareControlPlane(t)
	t.Cleanup(stopControlPlane)

	user, err := env.ControlPlane.AddUser(envtest.User{Name: "test-user", Groups: []string{"system:masters"}}, env.Config)
	require.NoError(t, err)
	kubeconfig, err := user.KubeConfig()
	require.NoError(t, err)

	kubeconfigPath := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(kubeconfigPath, kubeconfig, 0o600))
	return kubeconfigPath
}

// TestUnsetRateLimitsWithAPF checks that the controller disables client-side
// rate limiting when the limits are unset and the API server has API Priority
// and Fairness enabled.
func TestUnsetRateLimitsWithAPF(t *testing.T) {
	factory, err := controllerpkg.NewContextFactory(t.Context(), controllerpkg.ContextOptions{
		Kubeconfig: writeKubeconfig(t),
	})
	require.NoError(t, err)

	ctx, err := factory.Build("test")
	require.NoError(t, err)

	assert.Equal(t, float32(-1), ctx.RESTConfig.QPS)
	assert.Nil(t, ctx.RESTConfig.RateLimiter)
}

// TestLeaderElectionWithSaturatedRateLimit checks that an explicit rate limit
// is honored on an API server with API Priority and Fairness enabled, and that
// leader election keeps renewing its lease while reconciler traffic saturates
// that limit.
func TestLeaderElectionWithSaturatedRateLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	factory, err := controllerpkg.NewContextFactory(ctx, controllerpkg.ContextOptions{
		Kubeconfig:         writeKubeconfig(t),
		KubernetesAPIQPS:   new(float32(1)),
		KubernetesAPIBurst: new(int32(1)),
	})
	require.NoError(t, err)

	reconcilerCtx, err := factory.Build("reconciler")
	require.NoError(t, err)

	// Saturate the shared reconciler rate limiter.
	loadCtx, stopLoad := context.WithCancel(ctx)
	defer stopLoad()
	var reconcilerRequests atomic.Int32
	for range 10 {
		go func() {
			for loadCtx.Err() == nil {
				if _, err := reconcilerCtx.Client.CoreV1().ConfigMaps("default").List(loadCtx, metav1.ListOptions{}); err == nil {
					reconcilerRequests.Add(1)
				}
			}
		}()
	}

	leaderElectionClient, err := factory.LeaderElectionClient()
	require.NoError(t, err)
	lock, err := resourcelock.New(
		resourcelock.LeasesResourceLock,
		"default",
		"rate-limit-test",
		leaderElectionClient.CoreV1(),
		leaderElectionClient.CoordinationV1(),
		resourcelock.ResourceLockConfig{Identity: "test"},
	)
	require.NoError(t, err)

	elected := make(chan struct{})
	lost := make(chan struct{})
	elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:          lock,
		LeaseDuration: 3 * time.Second,
		RenewDeadline: 2 * time.Second,
		RetryPeriod:   250 * time.Millisecond,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(context.Context) { close(elected) },
			OnStoppedLeading: func() { close(lost) },
		},
	})
	require.NoError(t, err)

	electionCtx, stopElection := context.WithCancel(ctx)
	defer stopElection()
	go elector.Run(electionCtx)

	select {
	case <-elected:
	case <-time.After(10 * time.Second):
		t.Fatal("leader election did not acquire the lease")
	}

	// Hold the lease for several renew deadlines, so that it is renewed many
	// times while the reconciler rate limiter is saturated.
	reconcilerRequests.Store(0)
	const holdPeriod = 6 * time.Second
	select {
	case <-lost:
		t.Fatal("leader election lost the lease while the reconciler rate limit was saturated")
	case <-time.After(holdPeriod):
	}

	lease, err := leaderElectionClient.CoordinationV1().Leases("default").Get(ctx, "rate-limit-test", metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, lease.Spec.RenewTime)
	assert.WithinDuration(t, time.Now(), lease.Spec.RenewTime.Time, time.Second)

	// At 1 QPS with a burst of 1, the reconcilers completed at most one
	// request per second, plus one for a request in flight at each end.
	assert.LessOrEqual(t, reconcilerRequests.Load(), int32(holdPeriod/time.Second)+2)
}
