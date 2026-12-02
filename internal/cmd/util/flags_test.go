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
	cases := []struct {
		name    string
		initQPS *float32
		initB   *int32
		args    []string
		expQPS  *float32
		expB    *int32
		expErr  bool
		expStrQ string
		expStrB string
	}{
		{name: "unset stays nil"},
		{name: "positive values", args: []string{"--kube-api-qps=20.5", "--kube-api-burst=50"}, expQPS: new(float32(20.5)), expB: new(int32(50)), expStrQ: "20.5", expStrB: "50"},
		{name: "explicit zero", args: []string{"--kube-api-qps=0", "--kube-api-burst=0"}, expQPS: new(float32(0)), expB: new(int32(0)), expStrQ: "0", expStrB: "0"},
		{name: "explicit -1", args: []string{"--kube-api-qps=-1", "--kube-api-burst=-1"}, expQPS: new(float32(-1)), expB: new(int32(-1)), expStrQ: "-1", expStrB: "-1"},
		{name: "overrides one pre-populated field", initQPS: new(float32(20)), initB: new(int32(50)), args: []string{"--kube-api-qps=30"}, expQPS: new(float32(30)), expB: new(int32(50)), expStrQ: "30", expStrB: "50"},
		{name: "invalid qps", args: []string{"--kube-api-qps=abc"}, expErr: true},
		{name: "invalid burst", args: []string{"--kube-api-burst=1.5"}, expErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			qps, burst := tc.initQPS, tc.initB
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			AddKubernetesAPIRateLimitFlags(fs, &qps, &burst)

			err := fs.Parse(tc.args)
			if tc.expErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expQPS, qps)
			assert.Equal(t, tc.expB, burst)
			assert.Equal(t, tc.expStrQ, fs.Lookup("kube-api-qps").Value.String())
			assert.Equal(t, tc.expStrB, fs.Lookup("kube-api-burst").Value.String())
			assert.Equal(t, "float32", fs.Lookup("kube-api-qps").Value.Type())
			assert.Equal(t, "int32", fs.Lookup("kube-api-burst").Value.Type())
		})
	}
}
