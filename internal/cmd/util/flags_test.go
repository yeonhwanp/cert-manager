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
	t.Run("unset flags leave pointers nil", func(t *testing.T) {
		var qps *float32
		var burst *int32
		fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
		AddKubernetesAPIRateLimitFlags(fs, &qps, &burst)

		require.NoError(t, fs.Parse(nil))
		assert.Nil(t, qps)
		assert.Nil(t, burst)
		assert.False(t, fs.Changed("kube-api-qps"))
		assert.False(t, fs.Changed("kube-api-burst"))
		assert.Equal(t, "", fs.Lookup("kube-api-qps").Value.String())
		assert.Equal(t, "", fs.Lookup("kube-api-burst").Value.String())
		assert.Equal(t, "float32", fs.Lookup("kube-api-qps").Value.Type())
		assert.Equal(t, "int32", fs.Lookup("kube-api-burst").Value.Type())
	})

	t.Run("explicit values including zero and -1 populate pointers", func(t *testing.T) {
		cases := []struct {
			name     string
			args     []string
			expQPS   *float32
			expBurst *int32
		}{
			{
				name:     "positive values",
				args:     []string{"--kube-api-qps=20.5", "--kube-api-burst=50"},
				expQPS:   new(float32(20.5)),
				expBurst: new(int32(50)),
			},
			{
				name:     "explicit zero values",
				args:     []string{"--kube-api-qps=0", "--kube-api-burst=0"},
				expQPS:   new(float32(0)),
				expBurst: new(int32(0)),
			},
			{
				name:     "explicit -1 values",
				args:     []string{"--kube-api-qps=-1", "--kube-api-burst=-1"},
				expQPS:   new(float32(-1)),
				expBurst: new(int32(-1)),
			},
			{
				name:     "only qps passed",
				args:     []string{"--kube-api-qps=15"},
				expQPS:   new(float32(15)),
				expBurst: nil,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var qps *float32
				var burst *int32
				fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
				AddKubernetesAPIRateLimitFlags(fs, &qps, &burst)

				require.NoError(t, fs.Parse(tc.args))
				assert.Equal(t, tc.expQPS, qps)
				assert.Equal(t, tc.expBurst, burst)
			})
		}
	})

	t.Run("preserves pre-populated values unless overridden by flag", func(t *testing.T) {
		qps := new(float32(20))
		burst := new(int32(50))
		fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
		AddKubernetesAPIRateLimitFlags(fs, &qps, &burst)

		require.NoError(t, fs.Parse([]string{"--kube-api-qps=30"}))
		require.NotNil(t, qps)
		require.NotNil(t, burst)
		assert.Equal(t, float32(30), *qps)
		assert.Equal(t, int32(50), *burst)
		assert.Equal(t, "30", fs.Lookup("kube-api-qps").Value.String())
		assert.Equal(t, "50", fs.Lookup("kube-api-burst").Value.String())
	})

	t.Run("invalid syntax returns parse error", func(t *testing.T) {
		var qps *float32
		var burst *int32
		fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
		AddKubernetesAPIRateLimitFlags(fs, &qps, &burst)

		assert.Error(t, fs.Parse([]string{"--kube-api-qps=not-a-number"}))
		assert.Error(t, fs.Parse([]string{"--kube-api-burst=1.5"}))
	})
}
