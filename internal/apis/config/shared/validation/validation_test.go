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

package validation

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/cert-manager/cert-manager/internal/apis/config/shared"
)

func TestValidateTLSConfig(t *testing.T) {
	tests := []struct {
		name   string
		config *shared.TLSConfig
		errs   func(*shared.TLSConfig) field.ErrorList
	}{
		{
			"with valid config",
			&shared.TLSConfig{},
			nil,
		},
		{
			"with both filesystem and dynamic tls configured",
			&shared.TLSConfig{
				Filesystem: shared.FilesystemServingConfig{
					CertFile: "/test.crt",
					KeyFile:  "/test.key",
				},
				Dynamic: shared.DynamicServingConfig{
					SecretNamespace: "cert-manager",
					SecretName:      "test",
					DNSNames:        []string{"example.com"},
				},
			},
			func(cc *shared.TLSConfig) field.ErrorList {
				return field.ErrorList{
					field.Invalid(nil, cc, "cannot specify both filesystem based and dynamic TLS configuration"),
				}
			},
		},
		{
			"with valid filesystem tls config",
			&shared.TLSConfig{
				Filesystem: shared.FilesystemServingConfig{
					CertFile: "/test.crt",
					KeyFile:  "/test.key",
				},
			},
			nil,
		},
		{
			"with valid tls config missing keyfile",
			&shared.TLSConfig{
				Filesystem: shared.FilesystemServingConfig{
					CertFile: "/test.crt",
				},
			},
			func(cc *shared.TLSConfig) field.ErrorList {
				return field.ErrorList{
					field.Required(field.NewPath("filesystem.keyFile"), "must be specified when using filesystem based TLS config"),
				}
			},
		},
		{
			"with valid tls config missing certfile",
			&shared.TLSConfig{
				Filesystem: shared.FilesystemServingConfig{
					KeyFile: "/test.key",
				},
			},
			func(cc *shared.TLSConfig) field.ErrorList {
				return field.ErrorList{
					field.Required(field.NewPath("filesystem.certFile"), "must be specified when using filesystem based TLS config"),
				}
			},
		},
		{
			"with valid dynamic tls config",
			&shared.TLSConfig{
				Dynamic: shared.DynamicServingConfig{
					SecretNamespace: "cert-manager",
					SecretName:      "test",
					DNSNames:        []string{"example.com"},
				},
			},
			nil,
		},
		{
			"with dynamic tls missing secret namespace",
			&shared.TLSConfig{
				Dynamic: shared.DynamicServingConfig{
					SecretName: "test",
					DNSNames:   []string{"example.com"},
				},
			},
			func(cc *shared.TLSConfig) field.ErrorList {
				return field.ErrorList{
					field.Required(field.NewPath("dynamic.secretNamespace"), "must be specified when using dynamic TLS config"),
				}
			},
		},
		{
			"with dynamic tls missing secret name",
			&shared.TLSConfig{
				Dynamic: shared.DynamicServingConfig{
					SecretNamespace: "cert-manager",
					DNSNames:        []string{"example.com"},
				},
			},
			func(cc *shared.TLSConfig) field.ErrorList {
				return field.ErrorList{
					field.Required(field.NewPath("dynamic.secretName"), "must be specified when using dynamic TLS config"),
				}
			},
		},
		{
			"with dynamic tls missing dns names",
			&shared.TLSConfig{
				Dynamic: shared.DynamicServingConfig{
					SecretName:      "test",
					SecretNamespace: "cert-manager",
					DNSNames:        nil,
				},
			},
			func(cc *shared.TLSConfig) field.ErrorList {
				return field.ErrorList{
					field.Required(field.NewPath("dynamic.dnsNames"), "must be specified when using dynamic TLS config"),
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errList := ValidateTLSConfig(tt.config, nil)
			var expErrs field.ErrorList
			if tt.errs != nil {
				expErrs = tt.errs(tt.config)
			}
			assert.ElementsMatch(t, expErrs, errList)
		})
	}
}

func TestValidateLeaderElectionConfig(t *testing.T) {
	tests := []struct {
		name   string
		config *shared.LeaderElectionConfig
		errs   func(*shared.LeaderElectionConfig) field.ErrorList
	}{
		{
			"with valid config",
			&shared.LeaderElectionConfig{},
			nil,
		},
		{
			"with leader election enabled but missing durations",
			&shared.LeaderElectionConfig{
				Enabled: true,
			},
			func(cc *shared.LeaderElectionConfig) field.ErrorList {
				return field.ErrorList{
					field.Invalid(field.NewPath("leaseDuration"), cc.LeaseDuration, "must be greater than 0"),
					field.Invalid(field.NewPath("renewDeadline"), cc.RenewDeadline, "must be greater than 0"),
					field.Invalid(field.NewPath("retryPeriod"), cc.RetryPeriod, "must be greater than 0"),
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errList := ValidateLeaderElectionConfig(tt.config, nil)
			var expErrs field.ErrorList
			if tt.errs != nil {
				expErrs = tt.errs(tt.config)
			}
			assert.ElementsMatch(t, expErrs, errList)
		})
	}
}

func TestValidateKubernetesAPIRateLimits(t *testing.T) {
	tests := []struct {
		name  string
		qps   *float32
		burst *int32
		errs  field.ErrorList
	}{
		{
			name: "with both unset",
		},
		{
			name:  "with both set to -1",
			qps:   new(float32(-1)),
			burst: new(int32(-1)),
		},
		{
			name:  "with QPS of 1 and equal burst",
			qps:   new(float32(1)),
			burst: new(int32(1)),
		},
		{
			name:  "with burst greater than QPS",
			qps:   new(float32(20)),
			burst: new(int32(50)),
		},
		{
			name: "with only QPS set",
			qps:  new(float32(20)),
			errs: field.ErrorList{field.Required(field.NewPath("kubernetesAPIBurst"), "must be set when kubernetesAPIQPS is set")},
		},
		{
			name:  "with only burst set",
			burst: new(int32(50)),
			errs:  field.ErrorList{field.Required(field.NewPath("kubernetesAPIQPS"), "must be set when kubernetesAPIBurst is set")},
		},
		{
			name:  "with QPS of -1 and positive burst",
			qps:   new(float32(-1)),
			burst: new(int32(50)),
			errs:  field.ErrorList{field.Invalid(field.NewPath("kubernetesAPIBurst"), int32(50), "must be -1 when kubernetesAPIQPS is -1")},
		},
		{
			name:  "with zero QPS",
			qps:   new(float32(0)),
			burst: new(int32(50)),
			errs:  field.ErrorList{field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(0), "must be -1 or greater than or equal to 1")},
		},
		{
			name:  "with fractional QPS below 1",
			qps:   new(float32(0.5)),
			burst: new(int32(50)),
			errs:  field.ErrorList{field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(0.5), "must be -1 or greater than or equal to 1")},
		},
		{
			name:  "with fractional negative QPS",
			qps:   new(float32(-0.5)),
			burst: new(int32(-1)),
			errs:  field.ErrorList{field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(-0.5), "must be -1 or greater than or equal to 1")},
		},
		{
			name:  "with burst less than QPS",
			qps:   new(float32(20)),
			burst: new(int32(10)),
			errs:  field.ErrorList{field.Invalid(field.NewPath("kubernetesAPIBurst"), int32(10), "must be greater than or equal to kubernetesAPIQPS")},
		},
		{
			name:  "with positive QPS and burst of -1",
			qps:   new(float32(20)),
			burst: new(int32(-1)),
			errs:  field.ErrorList{field.Invalid(field.NewPath("kubernetesAPIBurst"), int32(-1), "must be greater than or equal to kubernetesAPIQPS")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errList := ValidateKubernetesAPIRateLimits(tt.qps, tt.burst, nil)
			assert.Equal(t, tt.errs, errList)
		})
	}
}

func TestValidateKubernetesAPIRateLimitsRejectsNaN(t *testing.T) {
	errList := ValidateKubernetesAPIRateLimits(new(float32(math.NaN())), new(int32(1)), nil)

	require.Len(t, errList, 1)
	assert.Equal(t, field.ErrorTypeInvalid, errList[0].Type)
	assert.Equal(t, "kubernetesAPIQPS", errList[0].Field)
	assert.Equal(t, "must be -1 or greater than or equal to 1", errList[0].Detail)
}
