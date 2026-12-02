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

	"github.com/cert-manager/cert-manager/internal/kube"
	controllerpkg "github.com/cert-manager/cert-manager/pkg/controller"
	"github.com/cert-manager/cert-manager/test/apiserver"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// TestLeaderElectionUnderHardRateLimit checks that a 1 QPS reconciler limit,
// saturated by reconcile load, does not stop leader election renewing its lease.
func TestLeaderElectionUnderHardRateLimit(t *testing.T) {
	env, stop := apiserver.RunBareControlPlane(t)
	t.Cleanup(stop)
	user, err := env.ControlPlane.AddUser(envtest.User{Name: "test", Groups: []string{"system:masters"}}, env.Config)
	if err != nil {
		t.Fatal(err)
	}
	kubeconfig, err := user.KubeConfig()
	if err != nil {
		t.Fatal(err)
	}
	kubeconfigPath := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfigPath, kubeconfig, 0o600); err != nil {
		t.Fatal(err)
	}

	ctxFactory, err := controllerpkg.NewContextFactory(t.Context(), controllerpkg.ContextOptions{
		Kubeconfig:         kubeconfigPath,
		KubernetesAPIQPS:   new(float32(1)),
		KubernetesAPIBurst: new(int32(1)),
	})
	if err != nil {
		t.Fatal(err)
	}
	reconcilerCtx, err := ctxFactory.Build("reconciler")
	if err != nil {
		t.Fatal(err)
	}
	leaderCtx, err := ctxFactory.Build("leader-election")
	if err != nil {
		t.Fatal(err)
	}
	leaderClient := kubernetes.NewForConfigOrDie(kube.LeaderElectionRESTConfig(leaderCtx.RESTConfig))

	// Saturate the shared reconciler rate limiter.
	loadCtx, cancelLoad := context.WithCancel(t.Context())
	var load sync.WaitGroup
	t.Cleanup(func() { cancelLoad(); load.Wait() })
	for range 8 {
		load.Go(func() {
			for loadCtx.Err() == nil {
				_, _ = reconcilerCtx.Client.CoreV1().Namespaces().Get(loadCtx, "default", metav1.GetOptions{})
			}
		})
	}

	lock, err := resourcelock.New(resourcelock.LeasesResourceLock, "default", "test", leaderClient.CoreV1(), leaderClient.CoordinationV1(),
		resourcelock.ResourceLockConfig{Identity: "test", EventRecorder: leaderCtx.Recorder})
	if err != nil {
		t.Fatal(err)
	}
	leCtx, cancelLE := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelLE()
	var elected atomic.Int64
	elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:          lock,
		LeaseDuration: 2 * time.Second,
		RenewDeadline: time.Second,
		RetryPeriod:   200 * time.Millisecond,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(context.Context) { elected.Store(time.Now().UnixNano()) },
			OnStoppedLeading: func() {
				if leCtx.Err() == nil {
					t.Error("lost leadership while the reconciler rate limiter was saturated")
				}
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	elector.Run(leCtx)
	if elected.Load() == 0 {
		t.Fatal("never acquired leadership")
	}
	if held := time.Since(time.Unix(0, elected.Load())); held < 3*time.Second {
		t.Errorf("expected to hold leadership for at least 3s, held it for %s", held)
	}
}
