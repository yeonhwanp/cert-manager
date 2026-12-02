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
// --kube-api-burst flags that only write into the target pointers when passed.
func AddKubernetesAPIRateLimitFlags(fs *pflag.FlagSet, qps **float32, burst **int32) {
	fs.Var(&optionalFloat32{target: qps}, "kube-api-qps",
		"Maximum queries-per-second sent to the Kubernetes apiserver. "+
			"Unset uses AP&F when enabled and falls back to 20/50 otherwise; set both flags to -1 or >= 1.")
	fs.Var(&optionalInt32{target: burst}, "kube-api-burst",
		"Maximum burst of requests sent to the Kubernetes apiserver. Must be set together with --kube-api-qps.")
}

type optionalFloat32 struct{ target **float32 }

func (v *optionalFloat32) Type() string { return "float32" }
func (v *optionalFloat32) String() string {
	if *v.target == nil {
		return ""
	}
	return strconv.FormatFloat(float64(**v.target), 'g', -1, 32)
}
func (v *optionalFloat32) Set(s string) error {
	p, err := strconv.ParseFloat(s, 32)
	if err != nil {
		return err
	}
	*v.target = new(float32(p))
	return nil
}

type optionalInt32 struct{ target **int32 }

func (v *optionalInt32) Type() string { return "int32" }
func (v *optionalInt32) String() string {
	if *v.target == nil {
		return ""
	}
	return strconv.FormatInt(int64(**v.target), 10)
}
func (v *optionalInt32) Set(s string) error {
	p, err := strconv.ParseInt(s, 0, 32)
	if err != nil {
		return err
	}
	*v.target = new(int32(p))
	return nil
}
