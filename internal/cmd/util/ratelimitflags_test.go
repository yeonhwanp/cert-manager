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

package util

import (
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAddKubernetesAPIRateLimitFlags(t *testing.T) {
	tests := []struct {
		name          string
		args          []string
		initialQPS    *float32
		initialBurst  *int32
		expectedQPS   *float32
		expectedBurst *int32
	}{
		{
			name: "omitted flags leave values unset",
		},
		{
			name:          "omitted flags preserve existing values",
			initialQPS:    new(float32(7)),
			initialBurst:  new(int32(30)),
			expectedQPS:   new(float32(7)),
			expectedBurst: new(int32(30)),
		},
		{
			name:          "flags set values",
			args:          []string{"--kube-api-qps=2.5", "--kube-api-burst=10"},
			expectedQPS:   new(float32(2.5)),
			expectedBurst: new(int32(10)),
		},
		{
			name:          "flags set zero values",
			args:          []string{"--kube-api-qps=0", "--kube-api-burst=0"},
			expectedQPS:   new(float32(0)),
			expectedBurst: new(int32(0)),
		},
		{
			name:          "flags override existing values",
			args:          []string{"--kube-api-qps=-1", "--kube-api-burst=-1"},
			initialQPS:    new(float32(7)),
			initialBurst:  new(int32(30)),
			expectedQPS:   new(float32(-1)),
			expectedBurst: new(int32(-1)),
		},
		{
			name:          "one flag sets one value",
			args:          []string{"--kube-api-qps=20"},
			expectedQPS:   new(float32(20)),
			expectedBurst: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			qps, burst := tc.initialQPS, tc.initialBurst
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			AddKubernetesAPIRateLimitFlags(fs, &qps, &burst)

			require.NoError(t, fs.Parse(tc.args))

			assert.Equal(t, tc.expectedQPS, qps)
			assert.Equal(t, tc.expectedBurst, burst)
		})
	}
}

func TestAddKubernetesAPIRateLimitFlagsRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name          string
		args          []string
		errorContains string
	}{
		{
			name:          "non-numeric QPS",
			args:          []string{"--kube-api-qps=fast"},
			errorContains: `invalid argument "fast" for "--kube-api-qps" flag`,
		},
		{
			name:          "fractional burst",
			args:          []string{"--kube-api-burst=1.5"},
			errorContains: `invalid argument "1.5" for "--kube-api-burst" flag`,
		},
		{
			name:          "burst out of int32 range",
			args:          []string{"--kube-api-burst=2147483648"},
			errorContains: `invalid argument "2147483648" for "--kube-api-burst" flag`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var qps *float32
			var burst *int32
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			AddKubernetesAPIRateLimitFlags(fs, &qps, &burst)

			err := fs.Parse(tc.args)

			require.ErrorContains(t, err, tc.errorContains)
			assert.Nil(t, qps)
			assert.Nil(t, burst)
		})
	}
}

func TestAddKubernetesAPIRateLimitFlagsUsage(t *testing.T) {
	qps, burst := new(float32(7)), new(int32(30))
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	AddKubernetesAPIRateLimitFlags(fs, &qps, &burst)

	assert.Equal(t, "7", fs.Lookup("kube-api-qps").Value.String())
	assert.Equal(t, "30", fs.Lookup("kube-api-burst").Value.String())

	var unsetQPS *float32
	var unsetBurst *int32
	fs = pflag.NewFlagSet("test", pflag.ContinueOnError)
	AddKubernetesAPIRateLimitFlags(fs, &unsetQPS, &unsetBurst)

	assert.Equal(t, "", fs.Lookup("kube-api-qps").DefValue)
	assert.Equal(t, "", fs.Lookup("kube-api-burst").DefValue)
	assert.NotContains(t, fs.FlagUsages(), "(default")
}
