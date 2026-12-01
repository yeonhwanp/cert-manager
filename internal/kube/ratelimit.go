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

	flowcontrolapi "k8s.io/api/flowcontrol/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/transport"
	"k8s.io/client-go/util/flowcontrol"

	sharedvalidation "github.com/cert-manager/cert-manager/internal/apis/config/shared/validation"
	logf "github.com/cert-manager/cert-manager/pkg/logs"
)

const (
	// fallbackQPS and fallbackBurst are the client-side rate limits used when
	// none are configured and API Priority and Fairness is not detected.
	fallbackQPS   float32 = 20
	fallbackBurst int     = 50

	apfProbeTimeout = 5 * time.Second
)

// ConfigureRateLimits sets the client-side rate limits of restConfig.
//
// If qps and burst are both nil, it probes the API server for API Priority and
// Fairness (AP&F). If AP&F is enabled, client-side rate limiting is disabled.
// Otherwise, or if the probe fails, the limits are 20 QPS with a burst of 50.
// Configured values are always used, and a QPS of -1 disables client-side rate
// limiting.
//
// When a limit applies, restConfig gets a RateLimiter, so all clients built
// from restConfig or from a copy of it share one token bucket.
func ConfigureRateLimits(ctx context.Context, restConfig *rest.Config, qps *float32, burst *int32) error {
	if errs := sharedvalidation.ValidateKubernetesAPIRateLimits(qps, burst, nil); len(errs) > 0 {
		return fmt.Errorf("invalid Kubernetes API rate limits: %w", errs.ToAggregate())
	}

	log := logf.FromContext(ctx)

	switch {
	case qps != nil:
		// Validation ensures that burst is also set.
		restConfig.QPS, restConfig.Burst = *qps, int(*burst)
		if *qps > 0 && *qps < rest.DefaultQPS {
			log.V(logf.WarnLevel).Info("Kubernetes API QPS is configured below the client-go default, which can delay reconciliation", "qps", *qps, "clientGoDefaultQPS", rest.DefaultQPS)
		}
	case apfDetected(ctx, restConfig):
		restConfig.QPS, restConfig.Burst = -1, -1
	default:
		restConfig.QPS, restConfig.Burst = fallbackQPS, fallbackBurst
	}

	restConfig.RateLimiter = nil
	if restConfig.QPS > 0 {
		restConfig.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(restConfig.QPS, restConfig.Burst)
	}

	log.V(logf.InfoLevel).Info("configured Kubernetes API client-side rate limits", "qps", restConfig.QPS, "burst", restConfig.Burst)
	return nil
}

// WithPrivateRateLimiter returns a copy of restConfig whose clients do not
// share restConfig's client-side rate limiter. If restConfig has a rate
// limiter, the copy gets its own token bucket with the same QPS and burst.
func WithPrivateRateLimiter(restConfig *rest.Config) *rest.Config {
	restConfig = rest.CopyConfig(restConfig)
	if restConfig.RateLimiter != nil {
		restConfig.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(restConfig.QPS, restConfig.Burst)
	}
	return restConfig
}

// WithoutRateLimiter returns a copy of restConfig with client-side rate
// limiting disabled.
func WithoutRateLimiter(restConfig *rest.Config) *rest.Config {
	restConfig = rest.CopyConfig(restConfig)
	restConfig.RateLimiter = nil
	restConfig.QPS, restConfig.Burst = -1, -1
	return restConfig
}

// apfDetected reports whether the API server has API Priority and Fairness
// enabled. A failed probe is logged and reported as not enabled.
func apfDetected(ctx context.Context, restConfig *rest.Config) bool {
	probeCtx, cancel := context.WithTimeout(ctx, apfProbeTimeout)
	defer cancel()

	enabled, err := isAPFEnabled(probeCtx, restConfig)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to determine whether API Priority and Fairness is enabled, falling back to client-side rate limiting")
		return false
	}
	return enabled
}

// serverURL returns the base URL for the cluster based on the supplied config.
// Host and Version are required. GroupVersion is ignored.
// Based on `serverURL` from kubernetes-sigs/cli-utils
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

// Based on `IsEnabled` from kubernetes-sigs/cli-utils
func isAPFEnabled(ctx context.Context, config *rest.Config) (bool, error) {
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
		resp.Body.Close()
	}

	// If the flowcontrol header is present, AP&F is enabled.
	if value := resp.Header.Get(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID); value != "" {
		return true, nil
	}

	return false, nil
}
