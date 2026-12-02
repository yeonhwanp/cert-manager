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
			name:  "both unset (auto)",
			qps:   nil,
			burst: nil,
			errs:  nil,
		},
		{
			name:  "both -1 (explicitly unlimited)",
			qps:   new(float32(-1)),
			burst: new(int32(-1)),
			errs:  nil,
		},
		{
			name:  "minimum valid explicit values",
			qps:   new(float32(1)),
			burst: new(int32(1)),
			errs:  nil,
		},
		{
			name:  "fractional qps with burst >= qps",
			qps:   new(float32(1.5)),
			burst: new(int32(2)),
			errs:  nil,
		},
		{
			name:  "typical explicit values",
			qps:   new(float32(20)),
			burst: new(int32(50)),
			errs:  nil,
		},
		{
			name:  "both zero rejected",
			qps:   new(float32(0)),
			burst: new(int32(0)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(0), "must be -1 or greater than or equal to 1"),
				field.Invalid(field.NewPath("kubernetesAPIBurst"), int32(0), "must be -1 or greater than or equal to 1"),
			},
		},
		{
			name:  "zero qps rejected",
			qps:   new(float32(0)),
			burst: new(int32(10)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(0), "must be -1 or greater than or equal to 1"),
			},
		},
		{
			name:  "zero burst rejected",
			qps:   new(float32(10)),
			burst: new(int32(0)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIBurst"), int32(0), "must be -1 or greater than or equal to 1"),
			},
		},
		{
			name:  "fractional negative qps rejected",
			qps:   new(float32(-0.5)),
			burst: new(int32(10)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(-0.5), "must be -1 or greater than or equal to 1"),
			},
		},
		{
			name:  "fractional positive qps below 1 rejected",
			qps:   new(float32(0.5)),
			burst: new(int32(10)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(0.5), "must be -1 or greater than or equal to 1"),
			},
		},
		{
			name:  "qps less than -1 rejected",
			qps:   new(float32(-2)),
			burst: new(int32(10)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(-2), "must be -1 or greater than or equal to 1"),
			},
		},
		{
			name:  "burst less than -1 rejected",
			qps:   new(float32(10)),
			burst: new(int32(-2)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIBurst"), int32(-2), "must be -1 or greater than or equal to 1"),
			},
		},
		{
			name:  "qps -1 with positive burst rejected",
			qps:   new(float32(-1)),
			burst: new(int32(10)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIBurst"), int32(10), "must be -1 when kubernetesAPIQPS is -1"),
			},
		},
		{
			name:  "positive qps with burst -1 rejected",
			qps:   new(float32(10)),
			burst: new(int32(-1)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(10), "must be -1 when kubernetesAPIBurst is -1"),
			},
		},
		{
			name:  "burst lower than qps rejected",
			qps:   new(float32(2)),
			burst: new(int32(1)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIBurst"), int32(1), "must be greater than or equal to kubernetesAPIQPS"),
			},
		},
		{
			name:  "burst lower than fractional qps rejected",
			qps:   new(float32(1.5)),
			burst: new(int32(1)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIBurst"), int32(1), "must be greater than or equal to kubernetesAPIQPS"),
			},
		},
		{
			name:  "only qps set rejected",
			qps:   new(float32(20)),
			burst: nil,
			errs: field.ErrorList{
				field.Required(field.NewPath("kubernetesAPIBurst"), "must be set when kubernetesAPIQPS is set"),
			},
		},
		{
			name:  "only burst set rejected",
			qps:   nil,
			burst: new(int32(50)),
			errs: field.ErrorList{
				field.Required(field.NewPath("kubernetesAPIQPS"), "must be set when kubernetesAPIBurst is set"),
			},
		},
		{
			name:  "invalid qps with unset burst reports both",
			qps:   new(float32(0)),
			burst: nil,
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(0), "must be -1 or greater than or equal to 1"),
				field.Required(field.NewPath("kubernetesAPIBurst"), "must be set when kubernetesAPIQPS is set"),
			},
		},
		{
			name:  "unset qps with invalid burst reports both",
			qps:   nil,
			burst: new(int32(0)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIBurst"), int32(0), "must be -1 or greater than or equal to 1"),
				field.Required(field.NewPath("kubernetesAPIQPS"), "must be set when kubernetesAPIBurst is set"),
			},
		},
		{
			name:  "NaN qps rejected",
			qps:   new(float32(math.NaN())),
			burst: new(int32(10)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(math.NaN()), "must be -1 or greater than or equal to 1"),
			},
		},
		{
			name:  "+Inf qps rejected",
			qps:   new(float32(math.Inf(1))),
			burst: new(int32(10)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(math.Inf(1)), "must be -1 or greater than or equal to 1"),
			},
		},
		{
			name:  "-Inf qps rejected",
			qps:   new(float32(math.Inf(-1))),
			burst: new(int32(10)),
			errs: field.ErrorList{
				field.Invalid(field.NewPath("kubernetesAPIQPS"), float32(math.Inf(-1)), "must be -1 or greater than or equal to 1"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errList := ValidateKubernetesAPIRateLimits(tt.qps, tt.burst, nil)
			if len(tt.errs) == 1 && tt.qps != nil && math.IsNaN(float64(*tt.qps)) {
				// NaN != NaN prevents ElementsMatch from matching BadValue directly.
				assert.Len(t, errList, 1)
				assert.Equal(t, field.ErrorTypeInvalid, errList[0].Type)
				assert.Equal(t, "kubernetesAPIQPS", errList[0].Field)
				assert.Equal(t, "must be -1 or greater than or equal to 1", errList[0].Detail)
				return
			}
			assert.ElementsMatch(t, tt.errs, errList)
		})
	}
}
