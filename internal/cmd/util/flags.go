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
	"fmt"
	"strconv"

	"github.com/spf13/pflag"
)

// AddKubernetesAPIRateLimitFlags registers --kube-api-qps and --kube-api-burst,
// which only set their targets when passed, so unset can be told apart from any value.
func AddKubernetesAPIRateLimitFlags(fs *pflag.FlagSet, qps **float32, burst **int32) {
	fs.Var(&optional[float32]{qps, func(s string) (float32, error) {
		f, err := strconv.ParseFloat(s, 32)
		return float32(f), err
	}}, "kube-api-qps", "indicates the maximum queries-per-second requests to the Kubernetes apiserver")
	fs.Var(&optional[int32]{burst, func(s string) (int32, error) {
		i, err := strconv.ParseInt(s, 0, 32)
		return int32(i), err
	}}, "kube-api-burst", "the maximum burst queries-per-second of requests sent to the Kubernetes apiserver")
}

type optional[T float32 | int32] struct {
	target **T
	parse  func(string) (T, error)
}

func (o *optional[T]) Type() string { return fmt.Sprintf("%T", *new(T)) }

func (o *optional[T]) String() string {
	if *o.target == nil {
		return ""
	}
	return fmt.Sprint(**o.target)
}

func (o *optional[T]) Set(s string) error {
	v, err := o.parse(s)
	if err != nil {
		return err
	}
	*o.target = &v
	return nil
}
