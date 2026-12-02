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
	flowcontrolapi "k8s.io/api/flowcontrol/v1"
	"k8s.io/client-go/rest"
	clientmetrics "k8s.io/client-go/tools/metrics"
	logsapi "k8s.io/component-base/logs/api/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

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

func TestConfigureRESTConfigs(t *testing.T) {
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
		{name: "auto APF enabled", apf: true, expQPS: -1, expBurst: -1, expProbes: 1},
		{name: "auto APF disabled fallback", apf: false, expQPS: 20, expBurst: 50, expProbes: 1},
		{name: "explicit honored despite APF", apf: true, qps: new(float32(12)), burst: new(int32(24)), expQPS: 12, expBurst: 24, expProbes: 0},
		{name: "invalid rejected", qps: new(float32(0)), burst: new(int32(10)), expErr: true},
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

			opts := &config.CAInjectorConfiguration{KubernetesAPIQPS: tc.qps, KubernetesAPIBurst: tc.burst}
			restCfg, leaderCfg, err := configureRESTConfigs(t.Context(), &rest.Config{Host: srv.URL, QPS: -1}, opts)
			if tc.expErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := probes.Load(); got != tc.expProbes {
				t.Fatalf("probes = %d, want %d", got, tc.expProbes)
			}
			if restCfg.QPS != tc.expQPS || restCfg.Burst != tc.expBurst {
				t.Fatalf("reconciler limits = (%v, %d), want (%v, %d)", restCfg.QPS, restCfg.Burst, tc.expQPS, tc.expBurst)
			}
			if (restCfg.RateLimiter != nil) != (tc.expQPS > 0) {
				t.Fatalf("reconciler RateLimiter nil=%v, want limited=%v", restCfg.RateLimiter == nil, tc.expQPS > 0)
			}
			if leaderCfg.RateLimiter == nil || leaderCfg.RateLimiter == restCfg.RateLimiter {
				t.Fatal("expected leader election config to have its own distinct RateLimiter")
			}
		})
	}
}
