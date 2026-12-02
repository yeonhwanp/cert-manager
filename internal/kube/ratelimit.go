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
	// DefaultKubernetesAPIQPS is the client-side QPS fallback when rate limits
	// are unset and API Priority and Fairness is disabled or cannot be detected.
	DefaultKubernetesAPIQPS float32 = 20

	// DefaultKubernetesAPIBurst is the client-side burst fallback when rate limits
	// are unset and API Priority and Fairness is disabled or cannot be detected.
	DefaultKubernetesAPIBurst int32 = 50

	// DefaultLeaderElectionQPS is the private QPS budget for leader election clients.
	DefaultLeaderElectionQPS float32 = 20

	// DefaultLeaderElectionBurst is the private burst budget for leader election clients.
	DefaultLeaderElectionBurst int32 = 50

	// LowKubernetesAPIQPSWarningThreshold is the QPS threshold below which a
	// startup warning is logged for explicitly configured client-side limits.
	LowKubernetesAPIQPSWarningThreshold float32 = 5

	// DefaultAPFProbeTimeout is the timeout used for the startup AP&F probe.
	DefaultAPFProbeTimeout = 5 * time.Second
)

// RateLimits represents the resolved client-side rate limiting settings for a
// Kubernetes REST client.
type RateLimits struct {
	// QPS is the resolved QPS limit, or -1 when client-side rate limiting is disabled.
	QPS float32
	// Burst is the resolved burst limit, or -1 when client-side rate limiting is disabled.
	Burst int32
}

// Unlimited reports whether client-side rate limiting is disabled.
func (r RateLimits) Unlimited() bool {
	return r.QPS < 0
}

// RateLimitReason describes how effective rate limits were determined.
type RateLimitReason string

const (
	// RateLimitReasonAutoAPFEnabled indicates options were unset and AP&F was detected.
	RateLimitReasonAutoAPFEnabled RateLimitReason = "auto-apf-enabled"
	// RateLimitReasonAutoAPFDisabled indicates options were unset and AP&F was not detected.
	RateLimitReasonAutoAPFDisabled RateLimitReason = "auto-apf-disabled"
	// RateLimitReasonAutoAPFProbeFailed indicates options were unset and the AP&F probe failed.
	RateLimitReasonAutoAPFProbeFailed RateLimitReason = "auto-apf-probe-failed"
	// RateLimitReasonExplicit indicates explicit numeric QPS/Burst limits were configured.
	RateLimitReasonExplicit RateLimitReason = "explicit"
	// RateLimitReasonExplicitDisabled indicates client-side rate limiting was explicitly disabled (-1).
	RateLimitReasonExplicitDisabled RateLimitReason = "explicit-disabled"
)

// RateLimitResolution captures the resolved limits together with how they were determined.
type RateLimitResolution struct {
	Limits   RateLimits
	Reason   RateLimitReason
	ProbeErr error
}

// ResolveRateLimits computes effective client-side rate limits from optional
// user configuration and a lazy AP&F probe. The probe is invoked only when both
// qps and burst are nil (Auto mode).
func ResolveRateLimits(qps *float32, burst *int32, probeAPF func() (bool, error)) (RateLimitResolution, error) {
	if errs := sharedvalidation.ValidateKubernetesAPIRateLimits(qps, burst, nil); len(errs) > 0 {
		return RateLimitResolution{}, fmt.Errorf("invalid Kubernetes API rate limits: %w", errs.ToAggregate())
	}

	if qps != nil && burst != nil {
		if *qps == -1 {
			return RateLimitResolution{
				Limits: RateLimits{QPS: -1, Burst: -1},
				Reason: RateLimitReasonExplicitDisabled,
			}, nil
		}
		return RateLimitResolution{
			Limits: RateLimits{QPS: *qps, Burst: *burst},
			Reason: RateLimitReasonExplicit,
		}, nil
	}

	apfEnabled, probeErr := probeAPF()
	if probeErr != nil {
		//nolint:nilerr // Probe failures intentionally fall back to conservative client-side rate limits and report ProbeErr for logging.
		return RateLimitResolution{
			Limits:   RateLimits{QPS: DefaultKubernetesAPIQPS, Burst: DefaultKubernetesAPIBurst},
			Reason:   RateLimitReasonAutoAPFProbeFailed,
			ProbeErr: probeErr,
		}, nil
	}
	if apfEnabled {
		return RateLimitResolution{
			Limits: RateLimits{QPS: -1, Burst: -1},
			Reason: RateLimitReasonAutoAPFEnabled,
		}, nil
	}
	return RateLimitResolution{
		Limits: RateLimits{QPS: DefaultKubernetesAPIQPS, Burst: DefaultKubernetesAPIBurst},
		Reason: RateLimitReasonAutoAPFDisabled,
	}, nil
}

// ConfigureRateLimits resolves and applies client-side rate limiting to
// restConfig in place. When both qps and burst are nil, it probes the API
// server for API Priority and Fairness (AP&F) with DefaultAPFProbeTimeout.
func ConfigureRateLimits(ctx context.Context, log logr.Logger, restConfig *rest.Config, qps *float32, burst *int32) error {
	resolution, err := ResolveRateLimits(qps, burst, func() (bool, error) {
		probeCtx, cancel := context.WithTimeout(ctx, DefaultAPFProbeTimeout)
		defer cancel()
		return IsAPFEnabled(probeCtx, restConfig)
	})
	if err != nil {
		return err
	}

	switch resolution.Reason {
	case RateLimitReasonAutoAPFProbeFailed:
		log.Error(resolution.ProbeErr,
			"Failed to determine whether API Priority and Fairness is enabled, falling back to client-side rate limiting",
			"qps", resolution.Limits.QPS,
			"burst", resolution.Limits.Burst,
		)
	case RateLimitReasonAutoAPFDisabled:
		log.Info(
			"API Priority and Fairness is not enabled, falling back to client-side rate limiting",
			"qps", resolution.Limits.QPS,
			"burst", resolution.Limits.Burst,
		)
	case RateLimitReasonAutoAPFEnabled:
		log.V(logf.InfoLevel).Info("API Priority and Fairness is enabled, disabling client-side rate limiting")
	case RateLimitReasonExplicitDisabled:
		log.V(logf.InfoLevel).Info("client-side rate limiting explicitly disabled")
	case RateLimitReasonExplicit:
		if resolution.Limits.QPS < LowKubernetesAPIQPSWarningThreshold {
			log.Info(
				"WARNING: configured Kubernetes API QPS limit is low and may degrade throughput",
				"qps", resolution.Limits.QPS,
				"burst", resolution.Limits.Burst,
			)
		} else {
			log.V(logf.InfoLevel).Info(
				"configured explicit Kubernetes API client-side rate limits",
				"qps", resolution.Limits.QPS,
				"burst", resolution.Limits.Burst,
			)
		}
	}

	if resolution.Limits.Unlimited() {
		restConfig.QPS = -1
		restConfig.Burst = -1
		restConfig.RateLimiter = nil
	} else {
		restConfig.QPS = resolution.Limits.QPS
		restConfig.Burst = int(resolution.Limits.Burst)
		restConfig.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(restConfig.QPS, restConfig.Burst)
	}

	return nil
}

// LeaderElectionRESTConfig returns a copy of base configured with its own
// private, generous rate limiter so leader election lease renewals can never be
// starved by reconciler traffic or strict explicit client-side caps.
func LeaderElectionRESTConfig(base *rest.Config) *rest.Config {
	cfg := rest.CopyConfig(base)
	cfg.QPS = DefaultLeaderElectionQPS
	cfg.Burst = int(DefaultLeaderElectionBurst)
	cfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(cfg.QPS, cfg.Burst)
	return cfg
}

// EventRecordingRESTConfig returns a copy of base configured with an
// independent rate limiter budget so event storms and reconcile traffic cannot
// starve each other.
func EventRecordingRESTConfig(base *rest.Config) *rest.Config {
	cfg := rest.CopyConfig(base)
	if cfg.QPS < 0 {
		cfg.QPS = -1
		cfg.Burst = -1
		cfg.RateLimiter = nil
		return cfg
	}

	qps := cfg.QPS
	burst := cfg.Burst
	if qps == 0 {
		qps = DefaultKubernetesAPIQPS
	}
	if burst <= 0 {
		burst = int(DefaultKubernetesAPIBurst)
	}
	cfg.QPS = qps
	cfg.Burst = burst
	cfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(qps, burst)
	return cfg
}

// serverURL returns the base URL for the cluster based on the supplied config.
// Host and Version are required. GroupVersion is ignored.
// Based on `serverURL` from kubernetes-sigs/cli-utils.
func serverURL(config *rest.Config) (*url.URL, error) {
	// TODO: move the default to secure when the apiserver supports TLS by default
	// config.Insecure is taken to mean "I want HTTPS but don't bother checking the certs against a CA."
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

// IsAPFEnabled probes the API server via HEAD /livez/ping and reports whether
// the API Priority and Fairness response header is present.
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

	// If the flowcontrol header is present, AP&F is enabled.
	if value := resp.Header.Get(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID); value != "" {
		return true, nil
	}

	return false, nil
}
