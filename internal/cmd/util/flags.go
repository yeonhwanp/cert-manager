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
	"strconv"

	"github.com/spf13/pflag"
)

// AddKubernetesAPIRateLimitFlags registers optional --kube-api-qps and
// --kube-api-burst flags that leave the target pointers untouched unless the
// flag is explicitly provided on the command line.
func AddKubernetesAPIRateLimitFlags(fs *pflag.FlagSet, qps **float32, burst **int32) {
	fs.Var(&optionalFloat32Value{target: qps}, "kube-api-qps",
		"Maximum queries-per-second of requests sent to the Kubernetes apiserver. "+
			"If unset (along with --kube-api-burst), client-side rate limiting is disabled when API Priority and Fairness is detected on the API server, and falls back to 20 QPS / 50 burst otherwise. "+
			"Must be set together with --kube-api-burst to either -1 (disable client-side rate limiting) or >= 1.")
	fs.Var(&optionalInt32Value{target: burst}, "kube-api-burst",
		"Maximum burst of requests sent to the Kubernetes apiserver. "+
			"Must be set together with --kube-api-qps to either -1 (when --kube-api-qps is -1) or >= --kube-api-qps.")
}

type optionalFloat32Value struct {
	target **float32
}

func (v *optionalFloat32Value) String() string {
	if v == nil || v.target == nil || *v.target == nil {
		return ""
	}
	return strconv.FormatFloat(float64(**v.target), 'g', -1, 32)
}

func (v *optionalFloat32Value) Set(s string) error {
	parsed, err := strconv.ParseFloat(s, 32)
	if err != nil {
		return err
	}
	f := float32(parsed)
	*v.target = &f
	return nil
}

func (v *optionalFloat32Value) Type() string {
	return "float32"
}

type optionalInt32Value struct {
	target **int32
}

func (v *optionalInt32Value) String() string {
	if v == nil || v.target == nil || *v.target == nil {
		return ""
	}
	return strconv.FormatInt(int64(**v.target), 10)
}

func (v *optionalInt32Value) Set(s string) error {
	parsed, err := strconv.ParseInt(s, 0, 32)
	if err != nil {
		return err
	}
	i := int32(parsed)
	*v.target = &i
	return nil
}

func (v *optionalInt32Value) Type() string {
	return "int32"
}
