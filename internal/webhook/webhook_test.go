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

package webhook

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr/testr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	flowcontrolapi "k8s.io/api/flowcontrol/v1"

	"github.com/cert-manager/cert-manager/internal/apis/config/shared"
	config "github.com/cert-manager/cert-manager/internal/apis/config/webhook"
	"github.com/cert-manager/cert-manager/pkg/server/tls"
	"github.com/cert-manager/cert-manager/pkg/server/tls/authority"
)

func TestNewCertManagerWebhookServer_RateLimiting(t *testing.T) {
	dynamicTLS := shared.TLSConfig{
		Dynamic: shared.DynamicServingConfig{
			SecretNamespace: "cert-manager",
			SecretName:      "cert-manager-webhook-ca",
			DNSNames:        []string{"cert-manager-webhook.cert-manager.svc"},
		},
	}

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
		{name: "explicit honored despite APF", apf: true, qps: new(float32(12)), burst: new(int32(24)), expQPS: 12, expBurst: 24},
		{name: "invalid limits rejected", qps: new(float32(0)), expErr: true},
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

			kubeconfigPath := filepath.Join(t.TempDir(), "kubeconfig")
			kubeconfig := fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- name: t\n  cluster:\n    server: %s\ncontexts:\n- name: t\n  context:\n    cluster: t\n    user: t\ncurrent-context: t\nusers:\n- name: t\n  user: {}\n", srv.URL)
			require.NoError(t, os.WriteFile(kubeconfigPath, []byte(kubeconfig), 0o600))

			webhookSrv, err := NewCertManagerWebhookServer(t.Context(), testr.New(t), config.WebhookConfiguration{
				KubeConfig:         kubeconfigPath,
				TLSConfig:          dynamicTLS,
				KubernetesAPIQPS:   tc.qps,
				KubernetesAPIBurst: tc.burst,
			})
			if tc.expErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expProbes, probes.Load())

			dynAuth := webhookSrv.CertificateSource.(*tls.DynamicSource).Authority.(*authority.DynamicAuthority)
			assert.Equal(t, tc.expQPS, dynAuth.RESTConfig.QPS)
			assert.Equal(t, tc.expBurst, dynAuth.RESTConfig.Burst)
			assert.Equal(t, tc.expQPS > 0, dynAuth.RESTConfig.RateLimiter != nil)
		})
	}
}
