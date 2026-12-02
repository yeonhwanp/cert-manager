/*
Copyright 2021 The cert-manager Authors.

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

package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	config "github.com/cert-manager/cert-manager/internal/apis/config/cainjector"
	"github.com/go-logr/logr/testr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	flowcontrolapi "k8s.io/api/flowcontrol/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	clientmetrics "k8s.io/client-go/tools/metrics"
	logsapi "k8s.io/component-base/logs/api/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/cert-manager/cert-manager/cainjector-binary/app/options"
)

func testCmdCommand(t *testing.T, tempDir string, yaml string, args func(string) []string) (*config.CAInjectorConfiguration, error) {
	var tempFilePath string

	func() {
		tempFile, err := os.CreateTemp(tempDir, "config-*.yaml")
		if err != nil {
			t.Error(err)
		}
		defer tempFile.Close()

		tempFilePath = tempFile.Name()

		if _, err := tempFile.WriteString(yaml); err != nil {
			t.Error(err)
		}
	}()

	var finalConfig *config.CAInjectorConfiguration

	if err := logsapi.ResetForTest(nil); err != nil {
		t.Error(err)
	}

	cmd := newCAInjectorCommand(t.Context(), func(ctx context.Context, cc *config.CAInjectorConfiguration) error {
		finalConfig = cc
		return nil
	}, args(tempFilePath))

	cmd.SetErr(io.Discard)
	cmd.SetOut(io.Discard)

	err := cmd.ExecuteContext(t.Context())
	return finalConfig, err
}

func TestFlagsAndConfigFile(t *testing.T) {
	type testCase struct {
		yaml      string
		args      func(string) []string
		expError  bool
		expConfig func(string) *config.CAInjectorConfiguration
	}

	configFromDefaults := func(
		fn func(string, *config.CAInjectorConfiguration),
	) func(string) *config.CAInjectorConfiguration {
		defaults, err := options.NewCAInjectorConfiguration()
		if err != nil {
			t.Error(err)
		}
		return func(tempDir string) *config.CAInjectorConfiguration {
			fn(tempDir, defaults)
			return defaults
		}
	}

	tests := []testCase{
		{
			yaml: ``,
			args: func(tempFilePath string) []string {
				return []string{"--kubeconfig=valid"}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.CAInjectorConfiguration) {
				cc.KubeConfig = "valid"
			}),
		},
		{
			yaml: `
apiVersion: cainjector.config.cert-manager.io/v1alpha1
kind: CAInjectorConfiguration
kubeConfig: "<invalid>"
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath, "--kubeconfig=valid"}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.CAInjectorConfiguration) {
				cc.KubeConfig = "valid"
			}),
		},
		{
			yaml: `
apiVersion: cainjector.config.cert-manager.io/v1alpha1
kind: CAInjectorConfiguration
kubeConfig: valid
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.CAInjectorConfiguration) {
				cc.KubeConfig = path.Join(tempDir, "valid")
			}),
		},
		{
			yaml: `
apiVersion: cainjector.config.cert-manager.io/v1alpha1
kind: CAInjectorConfiguration
enableDataSourceConfig: {}
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.CAInjectorConfiguration) {
			}),
		},
		{
			yaml: `
apiVersion: cainjector.config.cert-manager.io/v1alpha1
kind: CAInjectorConfiguration
enableDataSourceConfig: nil
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath}
			},
			expError: true,
		},
		{
			yaml: `
apiVersion: cainjector.config.cert-manager.io/v1alpha1
kind: CAInjectorConfiguration
enableInjectableConfig:
    validatingWebhookConfigurations: false
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath, "--enable-mutatingwebhookconfigurations-injectable=false"}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.CAInjectorConfiguration) {
				cc.EnableInjectableConfig.ValidatingWebhookConfigurations = false
				cc.EnableInjectableConfig.MutatingWebhookConfigurations = false
			}),
		},
		{
			yaml: `
apiVersion: cainjector.config.cert-manager.io/v1alpha1
kind: CAInjectorConfiguration
logging:
    verbosity: 2
    format: text
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.CAInjectorConfiguration) {
				cc.Logging.Verbosity = 2
				cc.Logging.Format = "text"
			}),
		},
		{
			yaml: ``,
			args: func(tempFilePath string) []string {
				return []string{"--kube-api-qps=20", "--kube-api-burst=50"}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.CAInjectorConfiguration) {
				cc.KubernetesAPIQPS = new(float32(20))
				cc.KubernetesAPIBurst = new(int32(50))
			}),
		},
		{
			yaml: ``,
			args: func(tempFilePath string) []string {
				return []string{"--kube-api-qps=0", "--kube-api-burst=50"}
			},
			expError: true,
		},
		{
			yaml: `
apiVersion: cainjector.config.cert-manager.io/v1alpha1
kind: CAInjectorConfiguration
kubernetesAPIQPS: 15
kubernetesAPIBurst: 30
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath, "--kube-api-qps=25"}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.CAInjectorConfiguration) {
				cc.KubernetesAPIQPS = new(float32(25))
				cc.KubernetesAPIBurst = new(int32(30))
			}),
		},
	}

	for i, tc := range tests {
		t.Run(fmt.Sprintf("test-%d", i), func(t *testing.T) {
			tempDir := t.TempDir()

			config, err := testCmdCommand(t, tempDir, tc.yaml, tc.args)
			if tc.expError != (err != nil) {
				if err == nil {
					t.Error("expected error, got nil")
				} else {
					t.Errorf("unexpected error: %v", err)
				}
			} else if !tc.expError {
				expConfig := tc.expConfig(tempDir)
				if !reflect.DeepEqual(config, expConfig) {
					t.Errorf("expected config %v but got %v", expConfig, config)
				}
			}
		})
	}
}

func TestRateLimiterLatencyMetricRegistered(t *testing.T) {
	clientmetrics.RateLimiterLatency.Observe(t.Context(), "GET", url.URL{Host: "cainjector-test.local:6443"}, 10*time.Millisecond)

	families, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("failed gathering metrics: %v", err)
	}

	for _, mf := range families {
		if mf.GetName() == "rest_client_rate_limiter_duration_seconds" {
			return
		}
	}
	t.Fatal("expected rest_client_rate_limiter_duration_seconds metric to be registered on controller-runtime registry")
}

func TestConfigureRESTConfigsAndManagerOptions(t *testing.T) {
	t.Run("auto mode with APF enabled disables reconciler rate limiting and isolates leader election", func(t *testing.T) {
		var probeCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probeCount.Add(1)
			w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "apf-uid")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		opts, err := options.NewCAInjectorConfiguration()
		require.NoError(t, err)

		restCfg, leaderCfg, err := configureRESTConfigs(t.Context(), testr.New(t), &rest.Config{Host: srv.URL, QPS: -1}, opts)
		require.NoError(t, err)
		assert.Equal(t, int32(1), probeCount.Load())
		assert.Equal(t, float32(-1), restCfg.QPS)
		assert.Equal(t, -1, restCfg.Burst)
		assert.Nil(t, restCfg.RateLimiter)
		require.NotNil(t, leaderCfg.RateLimiter)

		mgrOpts := buildManagerOptions(opts, runtime.NewScheme(), leaderCfg, metricsserver.Options{})
		assert.Same(t, leaderCfg, mgrOpts.LeaderElectionConfig)
	})

	t.Run("auto mode with APF disabled falls back to 20/50 even when base starts at -1", func(t *testing.T) {
		var probeCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probeCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		opts, err := options.NewCAInjectorConfiguration()
		require.NoError(t, err)

		restCfg, leaderCfg, err := configureRESTConfigs(t.Context(), testr.New(t), &rest.Config{Host: srv.URL, QPS: -1}, opts)
		require.NoError(t, err)
		assert.Equal(t, int32(1), probeCount.Load())
		assert.Equal(t, float32(20), restCfg.QPS)
		assert.Equal(t, 50, restCfg.Burst)
		require.NotNil(t, restCfg.RateLimiter)
		require.NotNil(t, leaderCfg.RateLimiter)
		assert.NotSame(t, restCfg.RateLimiter, leaderCfg.RateLimiter)

		mgrOpts := buildManagerOptions(opts, runtime.NewScheme(), leaderCfg, metricsserver.Options{})
		assert.Same(t, leaderCfg, mgrOpts.LeaderElectionConfig)
	})

	t.Run("explicit limits honored despite APF header and skip probe", func(t *testing.T) {
		var probeCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probeCount.Add(1)
			w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "apf-uid")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		opts, err := options.NewCAInjectorConfiguration()
		require.NoError(t, err)
		opts.KubernetesAPIQPS = new(float32(12))
		opts.KubernetesAPIBurst = new(int32(24))

		restCfg, leaderCfg, err := configureRESTConfigs(t.Context(), testr.New(t), &rest.Config{Host: srv.URL, QPS: -1}, opts)
		require.NoError(t, err)
		assert.Equal(t, int32(0), probeCount.Load())
		assert.Equal(t, float32(12), restCfg.QPS)
		assert.Equal(t, 24, restCfg.Burst)
		require.NotNil(t, restCfg.RateLimiter)
		require.NotNil(t, leaderCfg.RateLimiter)
		assert.NotSame(t, restCfg.RateLimiter, leaderCfg.RateLimiter)

		mgrOpts := buildManagerOptions(opts, runtime.NewScheme(), leaderCfg, metricsserver.Options{})
		assert.Same(t, leaderCfg, mgrOpts.LeaderElectionConfig)
	})

	t.Run("invalid rate limits return an error", func(t *testing.T) {
		opts, err := options.NewCAInjectorConfiguration()
		require.NoError(t, err)
		opts.KubernetesAPIQPS = new(float32(0))
		opts.KubernetesAPIBurst = new(int32(10))

		_, _, err = configureRESTConfigs(t.Context(), testr.New(t), &rest.Config{Host: "http://127.0.0.1:1"}, opts)
		assert.Error(t, err)
	})
}
