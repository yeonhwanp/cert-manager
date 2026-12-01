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

// AddKubernetesAPIRateLimitFlags adds the --kube-api-qps and --kube-api-burst
// flags. Each flag sets its target only when it is given on the command line,
// so an omitted flag leaves an unset value unset instead of replacing it with
// a default.
func AddKubernetesAPIRateLimitFlags(fs *pflag.FlagSet, qps **float32, burst **int32) {
	fs.Var(&optionalFloat32Value{target: qps}, "kube-api-qps", ""+
		"The maximum queries per second to the Kubernetes apiserver. "+
		"If --kube-api-qps and --kube-api-burst are both omitted, client-side rate limiting is disabled "+
		"when the apiserver has API Priority and Fairness enabled, and is otherwise 20 QPS with a burst of 50. "+
		"If set, it must be -1, which disables client-side rate limiting, or at least 1, "+
		"and --kube-api-burst must also be set. "+
		"Leader election and event recording do not count towards this limit.")
	fs.Var(&optionalInt32Value{target: burst}, "kube-api-burst", ""+
		"The maximum burst of requests to the Kubernetes apiserver. "+
		"If set, it must be at least --kube-api-qps, or -1 if --kube-api-qps is -1, "+
		"and --kube-api-qps must also be set.")
}

// optionalFloat32Value is a pflag.Value that allocates its target when set.
type optionalFloat32Value struct {
	target **float32
}

func (v *optionalFloat32Value) Set(s string) error {
	parsed, err := strconv.ParseFloat(s, 32)
	if err != nil {
		return err
	}
	*v.target = new(float32(parsed))
	return nil
}

func (v *optionalFloat32Value) String() string {
	if *v.target == nil {
		return ""
	}
	return strconv.FormatFloat(float64(**v.target), 'g', -1, 32)
}

func (v *optionalFloat32Value) Type() string {
	return "float32"
}

// optionalInt32Value is a pflag.Value that allocates its target when set.
type optionalInt32Value struct {
	target **int32
}

func (v *optionalInt32Value) Set(s string) error {
	parsed, err := strconv.ParseInt(s, 0, 32)
	if err != nil {
		return err
	}
	*v.target = new(int32(parsed))
	return nil
}

func (v *optionalInt32Value) String() string {
	if *v.target == nil {
		return ""
	}
	return strconv.FormatInt(int64(**v.target), 10)
}

func (v *optionalInt32Value) Type() string {
	return "int32"
}
