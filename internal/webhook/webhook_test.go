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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	flowcontrolapi "k8s.io/api/flowcontrol/v1"

	"github.com/cert-manager/cert-manager/internal/apis/config/shared"
	config "github.com/cert-manager/cert-manager/internal/apis/config/webhook"
	"github.com/cert-manager/cert-manager/pkg/server/tls"
	"github.com/cert-manager/cert-manager/pkg/server/tls/authority"
)

func TestNewCertManagerWebhookServerRateLimits(t *testing.T) {
	tests := []struct {
		name          string
		qps           *float32
		burst         *int32
		expectedQPS   float32
		expectedBurst int
	}{
		{
			name:          "unset with AP&F detected disables rate limiting",
			expectedQPS:   -1,
			expectedBurst: -1,
		},
		{
			name:          "explicit values are honored with AP&F detected",
			qps:           new(float32(7)),
			burst:         new(int32(30)),
			expectedQPS:   7,
			expectedBurst: 30,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "unused-uuid")
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			srv, err := NewCertManagerWebhookServer(t.Context(), logr.Discard(), config.WebhookConfiguration{
				//nolint:staticcheck // The test API server needs no kubeconfig.
				APIServerHost:      server.URL,
				KubernetesAPIQPS:   tc.qps,
				KubernetesAPIBurst: tc.burst,
				TLSConfig: shared.TLSConfig{
					Dynamic: shared.DynamicServingConfig{
						SecretNamespace: "cert-manager",
						SecretName:      "cert-manager-webhook-ca",
						DNSNames:        []string{"cert-manager-webhook"},
					},
				},
			})
			require.NoError(t, err)

			dynamicSource, ok := srv.CertificateSource.(*tls.DynamicSource)
			require.True(t, ok)
			dynamicAuthority, ok := dynamicSource.Authority.(*authority.DynamicAuthority)
			require.True(t, ok)
			assert.Equal(t, tc.expectedQPS, dynamicAuthority.RESTConfig.QPS)
			assert.Equal(t, tc.expectedBurst, dynamicAuthority.RESTConfig.Burst)
		})
	}
}

func TestNewCertManagerWebhookServerRejectsInvalidRateLimits(t *testing.T) {
	_, err := NewCertManagerWebhookServer(t.Context(), logr.Discard(), config.WebhookConfiguration{
		//nolint:staticcheck // The test API server needs no kubeconfig.
		APIServerHost:    "https://unused.example",
		KubernetesAPIQPS: new(float32(20)),
	})

	require.ErrorContains(t, err, "kubernetesAPIBurst: Required value")
}
