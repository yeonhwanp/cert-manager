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

func writeTestKubeconfig(t *testing.T, serverURL string) string {
	t.Helper()
	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: test
  cluster:
    server: %s
contexts:
- name: test
  context:
    cluster: test
    user: test
current-context: test
users:
- name: test
  user: {}
`, serverURL)
	p := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(p, []byte(kubeconfig), 0o600))
	return p
}

func TestNewCertManagerWebhookServer_RateLimiting(t *testing.T) {
	dynamicTLS := shared.TLSConfig{
		Dynamic: shared.DynamicServingConfig{
			SecretNamespace: "cert-manager",
			SecretName:      "cert-manager-webhook-ca",
			DNSNames:        []string{"cert-manager-webhook.cert-manager.svc"},
		},
	}

	t.Run("unset options with APF enabled disable client-side rate limiting", func(t *testing.T) {
		var probeCount atomic.Int32
		apiserver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probeCount.Add(1)
			w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "apf-uid")
			w.WriteHeader(http.StatusOK)
		}))
		defer apiserver.Close()

		srv, err := NewCertManagerWebhookServer(t.Context(), testr.New(t), config.WebhookConfiguration{
			KubeConfig: writeTestKubeconfig(t, apiserver.URL),
			TLSConfig:  dynamicTLS,
		})
		require.NoError(t, err)
		assert.Equal(t, int32(1), probeCount.Load())

		dynSource, ok := srv.CertificateSource.(*tls.DynamicSource)
		require.True(t, ok)
		dynAuth, ok := dynSource.Authority.(*authority.DynamicAuthority)
		require.True(t, ok)
		assert.Equal(t, float32(-1), dynAuth.RESTConfig.QPS)
		assert.Equal(t, -1, dynAuth.RESTConfig.Burst)
		assert.Nil(t, dynAuth.RESTConfig.RateLimiter)
	})

	t.Run("unset options without APF fall back to 20/50", func(t *testing.T) {
		var probeCount atomic.Int32
		apiserver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probeCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer apiserver.Close()

		srv, err := NewCertManagerWebhookServer(t.Context(), testr.New(t), config.WebhookConfiguration{
			KubeConfig: writeTestKubeconfig(t, apiserver.URL),
			TLSConfig:  dynamicTLS,
		})
		require.NoError(t, err)
		assert.Equal(t, int32(1), probeCount.Load())

		dynSource, ok := srv.CertificateSource.(*tls.DynamicSource)
		require.True(t, ok)
		dynAuth, ok := dynSource.Authority.(*authority.DynamicAuthority)
		require.True(t, ok)
		assert.Equal(t, float32(20), dynAuth.RESTConfig.QPS)
		assert.Equal(t, 50, dynAuth.RESTConfig.Burst)
		assert.NotNil(t, dynAuth.RESTConfig.RateLimiter)
	})

	t.Run("explicit limits honored despite APF header and skip probe", func(t *testing.T) {
		var probeCount atomic.Int32
		apiserver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probeCount.Add(1)
			w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "apf-uid")
			w.WriteHeader(http.StatusOK)
		}))
		defer apiserver.Close()

		srv, err := NewCertManagerWebhookServer(t.Context(), testr.New(t), config.WebhookConfiguration{
			KubeConfig:         writeTestKubeconfig(t, apiserver.URL),
			TLSConfig:          dynamicTLS,
			KubernetesAPIQPS:   new(float32(12)),
			KubernetesAPIBurst: new(int32(24)),
		})
		require.NoError(t, err)
		assert.Equal(t, int32(0), probeCount.Load())

		dynSource, ok := srv.CertificateSource.(*tls.DynamicSource)
		require.True(t, ok)
		dynAuth, ok := dynSource.Authority.(*authority.DynamicAuthority)
		require.True(t, ok)
		assert.Equal(t, float32(12), dynAuth.RESTConfig.QPS)
		assert.Equal(t, 24, dynAuth.RESTConfig.Burst)
		assert.NotNil(t, dynAuth.RESTConfig.RateLimiter)
	})

	t.Run("invalid limits return an error", func(t *testing.T) {
		_, err := NewCertManagerWebhookServer(t.Context(), testr.New(t), config.WebhookConfiguration{
			KubeConfig:       writeTestKubeconfig(t, "http://127.0.0.1:1"),
			KubernetesAPIQPS: new(float32(0)),
		})
		assert.Error(t, err)
	})
}
