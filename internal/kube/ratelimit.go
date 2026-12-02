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

package kube

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"time"

	"github.com/go-logr/logr"
	flowcontrolapi "k8s.io/api/flowcontrol/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/transport"
	"k8s.io/client-go/util/flowcontrol"

	sharedvalidation "github.com/cert-manager/cert-manager/internal/apis/config/shared/validation"
	logf "github.com/cert-manager/cert-manager/pkg/logs"
)

const (
	// DefaultKubernetesAPIQPS is the fallback QPS limit when rate limits are
	// unset and API Priority and Fairness (AP&F) is disabled or undetectable.
	DefaultKubernetesAPIQPS float32 = 20

	// DefaultKubernetesAPIBurst is the fallback burst limit when rate limits
	// are unset and API Priority and Fairness (AP&F) is disabled or undetectable.
	DefaultKubernetesAPIBurst int32 = 50

	lowQPSWarningThreshold float32 = 5
	apfProbeTimeout                = 5 * time.Second
)

// RateLimitsFor resolves effective (QPS, Burst) client-side rate limits from
// optional config values and a lazy AP&F probe. A returned QPS of -1 indicates
// client-side rate limiting is disabled. The probe is invoked only when both
// qps and burst are nil (Auto mode); probe errors fall back to 20/50 and are
// returned in probeErr for logging.
func RateLimitsFor(qps *float32, burst *int32, probeAPF func() (bool, error)) (resolvedQPS float32, resolvedBurst int32, probeErr error, err error) {
	if errs := sharedvalidation.ValidateKubernetesAPIRateLimits(qps, burst, nil); len(errs) > 0 {
		return 0, 0, nil, fmt.Errorf("invalid Kubernetes API rate limits: %w", errs.ToAggregate())
	}

	if qps != nil && burst != nil {
		return *qps, *burst, nil, nil
	}

	apfEnabled, probeErr := probeAPF()
	if probeErr != nil {
		return DefaultKubernetesAPIQPS, DefaultKubernetesAPIBurst, probeErr, nil
	}
	if apfEnabled {
		return -1, -1, nil, nil
	}
	return DefaultKubernetesAPIQPS, DefaultKubernetesAPIBurst, nil, nil
}

// ConfigureRateLimits resolves and applies client-side rate limiting to
// restConfig in place.
func ConfigureRateLimits(ctx context.Context, log logr.Logger, restConfig *rest.Config, qps *float32, burst *int32) error {
	resolvedQPS, resolvedBurst, probeErr, err := RateLimitsFor(qps, burst, func() (bool, error) {
		probeCtx, cancel := context.WithTimeout(ctx, apfProbeTimeout)
		defer cancel()
		return IsAPFEnabled(probeCtx, restConfig)
	})
	if err != nil {
		return err
	}

	switch {
	case probeErr != nil:
		log.Error(probeErr, "Failed to determine whether API Priority and Fairness is enabled, falling back to client-side rate limiting",
			"qps", resolvedQPS, "burst", resolvedBurst)
	case qps == nil && resolvedQPS < 0:
		log.V(logf.InfoLevel).Info("API Priority and Fairness is enabled, disabling client-side rate limiting")
	case qps == nil:
		log.Info("API Priority and Fairness is not enabled, falling back to client-side rate limiting",
			"qps", resolvedQPS, "burst", resolvedBurst)
	case resolvedQPS < 0:
		log.V(logf.InfoLevel).Info("client-side rate limiting explicitly disabled")
	case resolvedQPS < lowQPSWarningThreshold:
		log.Info("WARNING: configured Kubernetes API QPS limit is low and may degrade throughput",
			"qps", resolvedQPS, "burst", resolvedBurst)
	default:
		log.V(logf.InfoLevel).Info("configured explicit Kubernetes API client-side rate limits",
			"qps", resolvedQPS, "burst", resolvedBurst)
	}

	if resolvedQPS < 0 {
		restConfig.QPS = -1
		restConfig.Burst = -1
		restConfig.RateLimiter = nil
	} else {
		restConfig.QPS = resolvedQPS
		restConfig.Burst = int(resolvedBurst)
		restConfig.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(restConfig.QPS, restConfig.Burst)
	}
	return nil
}

// LeaderElectionRESTConfig returns a copy of base with its own private rate
// limiter so lease renewals cannot be starved by reconciler traffic or strict caps.
func LeaderElectionRESTConfig(base *rest.Config) *rest.Config {
	cfg := rest.CopyConfig(base)
	cfg.QPS = DefaultKubernetesAPIQPS
	cfg.Burst = int(DefaultKubernetesAPIBurst)
	cfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(cfg.QPS, cfg.Burst)
	return cfg
}

// EventRecordingRESTConfig returns a copy of base with an independent rate
// limiter budget so event bursts and reconcile traffic cannot starve each other.
func EventRecordingRESTConfig(base *rest.Config) *rest.Config {
	cfg := rest.CopyConfig(base)
	if cfg.QPS < 0 {
		cfg.QPS = -1
		cfg.Burst = -1
		cfg.RateLimiter = nil
		return cfg
	}
	if cfg.QPS == 0 {
		cfg.QPS = DefaultKubernetesAPIQPS
	}
	if cfg.Burst <= 0 {
		cfg.Burst = int(DefaultKubernetesAPIBurst)
	}
	cfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(cfg.QPS, cfg.Burst)
	return cfg
}

// Based on `serverURL` from kubernetes-sigs/cli-utils.
func serverURL(config *rest.Config) (*url.URL, error) {
	hasCA := len(config.CAFile) != 0 || len(config.CAData) != 0
	hasCert := len(config.CertFile) != 0 || len(config.CertData) != 0
	defaultTLS := hasCA || hasCert || config.Insecure
	host := config.Host
	if host == "" {
		host = "localhost"
	}
	hostURL, _, err := rest.DefaultServerURL(host, config.APIPath, schema.GroupVersion{}, defaultTLS)
	return hostURL, err
}

// IsAPFEnabled probes HEAD /livez/ping for the AP&F response header.
// Based on `IsEnabled` from kubernetes-sigs/cli-utils.
func IsAPFEnabled(ctx context.Context, config *rest.Config) (bool, error) {
	tcfg, err := config.TransportConfig()
	if err != nil {
		return false, fmt.Errorf("building transport config: %w", err)
	}
	rt, err := transport.New(tcfg)
	if err != nil {
		return false, fmt.Errorf("building round tripper: %w", err)
	}
	u, err := serverURL(config)
	if err != nil {
		return false, fmt.Errorf("parsing API server host URL: %w", err)
	}
	u.Path = path.Join(u.Path, "livez/ping")

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		return false, fmt.Errorf("building request: %w", err)
	}
	if config.UserAgent != "" {
		req.Header.Set("User-Agent", config.UserAgent)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return false, fmt.Errorf("making %s request: %w", u.Path, err)
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	return resp.Header.Get(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID) != "", nil
}
