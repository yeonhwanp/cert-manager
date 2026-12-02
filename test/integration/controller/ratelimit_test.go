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

package controller

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	controllerpkg "github.com/cert-manager/cert-manager/pkg/controller"
	"github.com/cert-manager/cert-manager/test/apiserver"
	"github.com/go-logr/logr"
	"github.com/go-logr/logr/testr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

func TestKubernetesAPIRateLimiting(t *testing.T) {
	env, stopControlPlane := apiserver.RunBareControlPlane(t)
	t.Cleanup(stopControlPlane)

	user, err := env.ControlPlane.AddUser(envtest.User{
		Name:   "rate-limit-test-user",
		Groups: []string{"system:masters"},
	}, env.Config)
	require.NoError(t, err)

	kubeconfigBytes, err := user.KubeConfig()
	require.NoError(t, err)

	kubeconfigPath := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(kubeconfigPath, kubeconfigBytes, 0o600))

	observerClient, err := kubernetes.NewForConfig(env.Config)
	require.NoError(t, err)

	t.Run("leader election lease renewal succeeds under hard 1 QPS limit and reconcile load", func(t *testing.T) {
		ctx := logr.NewContext(t.Context(), testr.New(t))

		ctxFactory, err := controllerpkg.NewContextFactory(ctx, controllerpkg.ContextOptions{
			Kubeconfig:         kubeconfigPath,
			KubernetesAPIQPS:   new(float32(1)),
			KubernetesAPIBurst: new(int32(1)),
		})
		require.NoError(t, err)

		reconcilerCtx, err := ctxFactory.Build("reconciler-load")
		require.NoError(t, err)
		assert.Equal(t, float32(1), reconcilerCtx.RESTConfig.QPS)
		assert.Equal(t, 1, reconcilerCtx.RESTConfig.Burst)
		require.NotNil(t, reconcilerCtx.RESTConfig.RateLimiter)

		leaderCtx, err := ctxFactory.BuildLeaderElection()
		require.NoError(t, err)
		require.NotNil(t, leaderCtx.RESTConfig.RateLimiter)
		assert.NotSame(t, reconcilerCtx.RESTConfig.RateLimiter, leaderCtx.RESTConfig.RateLimiter)

		const (
			leaseNamespace = "default"
			leaseName      = "cert-manager-rate-limit-test"
		)

		lock, err := resourcelock.New(
			resourcelock.LeasesResourceLock,
			leaseNamespace,
			leaseName,
			leaderCtx.Client.CoreV1(),
			leaderCtx.Client.CoordinationV1(),
			resourcelock.ResourceLockConfig{
				Identity:      "rate-limit-test-leader",
				EventRecorder: leaderCtx.Recorder,
			},
		)
		require.NoError(t, err)

		leCtx, cancelLE := context.WithCancel(ctx)
		defer cancelLE()

		elected := make(chan struct{})
		var leadershipLost atomic.Bool

		elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
			Lock:            lock,
			LeaseDuration:   3 * time.Second,
			RenewDeadline:   2 * time.Second,
			RetryPeriod:     500 * time.Millisecond,
			ReleaseOnCancel: true,
			Callbacks: leaderelection.LeaderCallbacks{
				OnStartedLeading: func(_ context.Context) {
					close(elected)
				},
				OnStoppedLeading: func() {
					if leCtx.Err() == nil {
						leadershipLost.Store(true)
					}
				},
			},
		})
		require.NoError(t, err)

		leDone := make(chan struct{})
		go func() {
			defer close(leDone)
			elector.Run(leCtx)
		}()
		t.Cleanup(func() {
			cancelLE()
			<-leDone
		})

		select {
		case <-elected:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting to acquire leader election lease")
		}

		initialLease, err := observerClient.CoordinationV1().Leases(leaseNamespace).Get(ctx, leaseName, metav1.GetOptions{})
		require.NoError(t, err)
		require.NotNil(t, initialLease.Spec.RenewTime)
		lastRenewTime := initialLease.Spec.RenewTime.Time

		// Saturate the reconciler client's 1 QPS / 1 burst token bucket with concurrent requests.
		loadCtx, cancelLoad := context.WithCancel(ctx)
		var loadWG sync.WaitGroup
		var completedReconcileReqs atomic.Int64
		loadStart := time.Now()

		const workers = 8
		for range workers {
			loadWG.Go(func() {
				for {
					_, getErr := reconcilerCtx.Client.CoreV1().Namespaces().Get(loadCtx, leaseNamespace, metav1.GetOptions{})
					if loadCtx.Err() != nil {
						return
					}
					if getErr == nil {
						completedReconcileReqs.Add(1)
					}
				}
			})
		}
		t.Cleanup(func() {
			cancelLoad()
			loadWG.Wait()
		})

		// Record an event while reconcile traffic is saturating the reconciler limiter.
		defaultNS, err := observerClient.CoreV1().Namespaces().Get(ctx, leaseNamespace, metav1.GetOptions{})
		require.NoError(t, err)
		reconcilerCtx.Recorder.Eventf(defaultNS, corev1.EventTypeNormal, "RateLimitTest", "event recorded on independent sink budget")

		// Verify the event recorded on the independent event sink budget reaches the API server
		// while reconcile traffic is still actively saturating the reconciler limiter.
		err = wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 5*time.Second, true, func(pollCtx context.Context) (bool, error) {
			events, listErr := observerClient.CoreV1().Events(leaseNamespace).List(pollCtx, metav1.ListOptions{})
			if listErr != nil {
				return false, listErr
			}
			for _, ev := range events.Items {
				if ev.Reason == "RateLimitTest" {
					return true, nil
				}
			}
			return false, nil
		})
		require.NoError(t, err, "expected event recorded during reconcile load to reach the API server")

		// Wait for at least 3 distinct lease renewals spanning beyond RenewDeadline (2s)
		// while the reconciler limiter stays saturated.
		var renewals int
		err = wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 10*time.Second, false, func(pollCtx context.Context) (bool, error) {
			if leadershipLost.Load() {
				return false, assert.AnError
			}
			lease, getErr := observerClient.CoordinationV1().Leases(leaseNamespace).Get(pollCtx, leaseName, metav1.GetOptions{})
			if getErr != nil {
				return false, getErr
			}
			if lease.Spec.RenewTime != nil && lease.Spec.RenewTime.After(lastRenewTime) {
				lastRenewTime = lease.Spec.RenewTime.Time
				renewals++
			}
			return renewals >= 3 && time.Since(loadStart) >= 2500*time.Millisecond && completedReconcileReqs.Load() >= 2, nil
		})
		cancelLoad()
		loadWG.Wait()
		loadDuration := time.Since(loadStart)

		require.NoError(t, err, "leader election failed to renew lease under 1 QPS reconcile load")
		assert.False(t, leadershipLost.Load(), "leader election lost leadership under reconcile load")

		// Confirm the reconciler's explicit 1 QPS / 1 burst cap was actively enforced
		// despite kube-apiserver advertising API Priority and Fairness.
		reqs := completedReconcileReqs.Load()
		maxExpected := int64(loadDuration.Seconds()) + 3 // 1 burst + 1 req/s + small scheduling slack
		assert.LessOrEqual(t, reqs, maxExpected, "reconciler completed %d requests in %s, exceeding 1 QPS cap", reqs, loadDuration)
	})

	t.Run("unset options disable client-side rate limiting against APF-enabled apiserver", func(t *testing.T) {
		ctx := logr.NewContext(t.Context(), testr.New(t))

		ctxFactory, err := controllerpkg.NewContextFactory(ctx, controllerpkg.ContextOptions{
			Kubeconfig: kubeconfigPath,
		})
		require.NoError(t, err)

		reconcilerCtx, err := ctxFactory.Build("reconciler-auto")
		require.NoError(t, err)
		assert.Equal(t, float32(-1), reconcilerCtx.RESTConfig.QPS)
		assert.Equal(t, -1, reconcilerCtx.RESTConfig.Burst)
		assert.Nil(t, reconcilerCtx.RESTConfig.RateLimiter)

		leaderCtx, err := ctxFactory.BuildLeaderElection()
		require.NoError(t, err)
		assert.NotNil(t, leaderCtx.RESTConfig.RateLimiter)
	})
}

func TestKubernetesAPIRateLimiting_APFDisabled(t *testing.T) {
	env := &envtest.Environment{
		AttachControlPlaneOutput: false,
	}
	env.ControlPlane.GetAPIServer().Configure().Set("enable-priority-and-fairness", "false")

	_, err := env.Start()
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, env.Stop())
	})

	user, err := env.ControlPlane.AddUser(envtest.User{
		Name:   "apf-disabled-test-user",
		Groups: []string{"system:masters"},
	}, env.Config)
	require.NoError(t, err)

	kubeconfigBytes, err := user.KubeConfig()
	require.NoError(t, err)

	kubeconfigPath := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(kubeconfigPath, kubeconfigBytes, 0o600))

	ctx := logr.NewContext(t.Context(), testr.New(t))

	ctxFactory, err := controllerpkg.NewContextFactory(ctx, controllerpkg.ContextOptions{
		Kubeconfig: kubeconfigPath,
	})
	require.NoError(t, err)

	reconcilerCtx, err := ctxFactory.Build("reconciler-fallback")
	require.NoError(t, err)
	assert.Equal(t, float32(20), reconcilerCtx.RESTConfig.QPS)
	assert.Equal(t, 50, reconcilerCtx.RESTConfig.Burst)
	require.NotNil(t, reconcilerCtx.RESTConfig.RateLimiter)

	leaderCtx, err := ctxFactory.BuildLeaderElection()
	require.NoError(t, err)
	require.NotNil(t, leaderCtx.RESTConfig.RateLimiter)
	assert.NotSame(t, reconcilerCtx.RESTConfig.RateLimiter, leaderCtx.RESTConfig.RateLimiter)
}
