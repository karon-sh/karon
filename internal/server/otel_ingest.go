package server

import (
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultOTelMetricsTTL  = 1 * time.Hour
	maxOTelFutureClockSkew = 5 * time.Minute
	maxOTelBodyBytes       = 4 << 20 // 4 MiB body cap
	maxOTelBatchServices   = 2000
)

// OTelServiceMetric represents live OpenTelemetry request-rate, error-rate, and p95 latency
// telemetry for a service, correlated to a Karon application when matched.
type OTelServiceMetric struct {
	ServiceName  string  `json:"service_name"`
	AppID        string  `json:"app_id,omitempty"`
	AppName      string  `json:"app_name,omitempty"`
	Team         string  `json:"team,omitempty"`
	Environment  string  `json:"environment,omitempty"`
	RPS          float64 `json:"rps"`
	ErrorRatePct float64 `json:"error_rate_pct"`
	P95LatencyMS float64 `json:"p95_latency_ms"`
	TrafficTier  string  `json:"traffic_tier"` // high (>=100), active (>0), idle (==0)
	Source       string  `json:"source"`
	UpdatedAt    string  `json:"updated_at"`
}

// OTelIngestResponse is returned by POST /api/v1/otel/metrics.
type OTelIngestResponse struct {
	Ingested   int                 `json:"ingested"`
	Correlated int                 `json:"correlated"`
	Services   []OTelServiceMetric `json:"services"`
}

// OTelServicesResponse is returned by GET /api/v1/otel/services.
type OTelServicesResponse struct {
	Services         []OTelServiceMetric `json:"services"`
	Total            int                 `json:"total"`
	CorrelatedCount  int                 `json:"correlated_count"`
	HighTrafficCount int                 `json:"high_traffic_count"`
	TTLSeconds       int64               `json:"ttl_seconds"`
}

// classifyTrafficTier categorizes an OTel-correlated service by request rate.
func classifyTrafficTier(rps float64) string {
	switch {
	case rps >= 100:
		return "high"
	case rps > 0:
		return "active"
	default:
		return "idle"
	}
}

// EffectiveOTelMetricsTTL returns the active OTel metric staleness TTL (defaults to 1h).
func (s *Store) EffectiveOTelMetricsTTL() time.Duration {
	if s != nil && s.OTelMetricsTTL > 0 {
		return s.OTelMetricsTTL
	}
	return defaultOTelMetricsTTL
}

// --- Flexible OTLP/HTTP JSON decoding structures ---

type otelIngestEnvelope struct {
	ResourceMetrics json.RawMessage `json:"resourceMetrics"`
	Services        json.RawMessage `json:"services"`
}

type otelSimpleServiceInput struct {
	ServiceName  string   `json:"service_name"`
	AppID        string   `json:"app_id"`
	Environment  string   `json:"environment"`
	RPS          float64  `json:"rps"`
	ErrorRatePct *float64 `json:"error_rate_pct"`
	ErrorRate    *float64 `json:"error_rate"`
	P95LatencyMS float64  `json:"p95_latency_ms"`
	Source       string   `json:"source"`
	UpdatedAt    string   `json:"updated_at,omitempty"`
}

type otlpFlexInt64 int64

func (f *otlpFlexInt64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if s == "" {
		*f = 0
		return nil
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		*f = otlpFlexInt64(iv)
		return nil
	}
	if uv, err := strconv.ParseUint(s, 10, 64); err == nil {
		if uv > math.MaxInt64 {
			*f = otlpFlexInt64(math.MaxInt64)
		} else {
			*f = otlpFlexInt64(uv)
		}
		return nil
	}
	if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
		*f = otlpFlexInt64(fv)
		return nil
	}
	return fmt.Errorf("invalid OTLP integer value %q", string(b))
}

type otlpFlexFloat64 float64

func (f *otlpFlexFloat64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if s == "" {
		*f = 0
		return nil
	}
	fv, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("invalid OTLP float value %q", string(b))
	}
	*f = otlpFlexFloat64(fv)
	return nil
}

type otlpIngestAnyValue struct {
	StringValue *string          `json:"stringValue,omitempty"`
	IntValue    *otlpFlexInt64   `json:"intValue,omitempty"`
	DoubleValue *otlpFlexFloat64 `json:"doubleValue,omitempty"`
	BoolValue   *bool            `json:"boolValue,omitempty"`
}

func (v otlpIngestAnyValue) asString() string {
	if v.StringValue != nil {
		return *v.StringValue
	}
	if v.IntValue != nil {
		return strconv.FormatInt(int64(*v.IntValue), 10)
	}
	if v.DoubleValue != nil {
		return strconv.FormatFloat(float64(*v.DoubleValue), 'f', -1, 64)
	}
	if v.BoolValue != nil {
		return strconv.FormatBool(*v.BoolValue)
	}
	return ""
}

type otlpIngestKeyValue struct {
	Key   string             `json:"key"`
	Value otlpIngestAnyValue `json:"value"`
}

type otlpIngestResource struct {
	Attributes []otlpIngestKeyValue `json:"attributes"`
}

type otlpIngestNumberDataPoint struct {
	Attributes        []otlpIngestKeyValue `json:"attributes"`
	StartTimeUnixNano otlpFlexInt64        `json:"startTimeUnixNano"`
	TimeUnixNano      otlpFlexInt64        `json:"timeUnixNano"`
	AsDouble          *otlpFlexFloat64     `json:"asDouble,omitempty"`
	AsInt             *otlpFlexInt64       `json:"asInt,omitempty"`
}

func (dp otlpIngestNumberDataPoint) numericValue() (float64, bool) {
	if dp.AsDouble != nil {
		return float64(*dp.AsDouble), true
	}
	if dp.AsInt != nil {
		return float64(*dp.AsInt), true
	}
	return 0, false
}

type otlpIngestHistogramDataPoint struct {
	Attributes        []otlpIngestKeyValue `json:"attributes"`
	StartTimeUnixNano otlpFlexInt64        `json:"startTimeUnixNano"`
	TimeUnixNano      otlpFlexInt64        `json:"timeUnixNano"`
	Count             otlpFlexInt64        `json:"count"`
	Sum               *otlpFlexFloat64     `json:"sum,omitempty"`
	BucketCounts      []otlpFlexInt64      `json:"bucketCounts"`
	ExplicitBounds    []otlpFlexFloat64    `json:"explicitBounds"`
	Max               *otlpFlexFloat64     `json:"max,omitempty"`
}

type otlpIngestGauge struct {
	DataPoints []otlpIngestNumberDataPoint `json:"dataPoints"`
}

type otlpIngestSum struct {
	DataPoints []otlpIngestNumberDataPoint `json:"dataPoints"`
}

type otlpIngestHistogram struct {
	DataPoints []otlpIngestHistogramDataPoint `json:"dataPoints"`
}

type otlpIngestMetric struct {
	Name      string               `json:"name"`
	Unit      string               `json:"unit"`
	Gauge     *otlpIngestGauge     `json:"gauge,omitempty"`
	Sum       *otlpIngestSum       `json:"sum,omitempty"`
	Histogram *otlpIngestHistogram `json:"histogram,omitempty"`
}

type otlpIngestScopeMetrics struct {
	Metrics []otlpIngestMetric `json:"metrics"`
}

type otlpIngestResourceMetrics struct {
	Resource     otlpIngestResource       `json:"resource"`
	ScopeMetrics []otlpIngestScopeMetrics `json:"scopeMetrics"`
}

type parsedOTelCandidate struct {
	metric        OTelServiceMetric
	k8sDeployment string
}

func sanitizeOTelField(raw string, maxLen int) string {
	clean := sanitizeBotText(strings.TrimSpace(raw))
	var b strings.Builder
	b.Grow(len(clean))
	for _, r := range clean {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if maxLen > 0 && len(out) > maxLen {
		out = out[:maxLen]
	}
	return out
}

// normalizeOTelTimestamp strictly canonicalizes an OTel metric timestamp as UTC RFC3339.
// Empty or unparseable values default to server UTC `now` (never persisting raw caller strings),
// and timestamps more than maxOTelFutureClockSkew in the future are clamped to `now` to prevent TTL bypass.
func normalizeOTelTimestamp(raw string, now time.Time) string {
	nowUTC := now.UTC()
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nowUTC.Format(time.RFC3339)
	}
	ts, err := parseOTelTimestamp(trimmed)
	if err != nil {
		return nowUTC.Format(time.RFC3339)
	}
	tsUTC := ts.UTC()
	if tsUTC.After(nowUTC.Add(maxOTelFutureClockSkew)) {
		return nowUTC.Format(time.RFC3339)
	}
	return tsUTC.Format(time.RFC3339)
}

func validateAndNormalizeOTelMetric(m *OTelServiceMetric) error {
	return validateAndNormalizeOTelMetricAt(m, time.Now().UTC())
}

func validateAndNormalizeOTelMetricAt(m *OTelServiceMetric, now time.Time) error {
	m.ServiceName = sanitizeOTelField(m.ServiceName, 128)
	m.AppID = sanitizeOTelField(m.AppID, 160)
	m.Environment = sanitizeOTelField(m.Environment, 64)
	m.Source = sanitizeOTelField(m.Source, 64)
	if m.Source == "" {
		m.Source = "otlp"
	}
	if m.ServiceName == "" {
		return fmt.Errorf("service_name is required")
	}
	if math.IsNaN(m.RPS) || math.IsInf(m.RPS, 0) || m.RPS < 0 {
		return fmt.Errorf("service %q has invalid rps %v (must be >= 0)", m.ServiceName, m.RPS)
	}
	if math.IsNaN(m.P95LatencyMS) || math.IsInf(m.P95LatencyMS, 0) || m.P95LatencyMS < 0 {
		return fmt.Errorf("service %q has invalid p95_latency_ms %v (must be >= 0)", m.ServiceName, m.P95LatencyMS)
	}
	if math.IsNaN(m.ErrorRatePct) || math.IsInf(m.ErrorRatePct, 0) {
		return fmt.Errorf("service %q has invalid error_rate_pct", m.ServiceName)
	}
	if m.ErrorRatePct < 0 {
		m.ErrorRatePct = 0
	} else if m.ErrorRatePct > 100 {
		m.ErrorRatePct = 100
	}
	m.RPS = math.Round(m.RPS*100) / 100
	m.ErrorRatePct = math.Round(m.ErrorRatePct*100) / 100
	m.P95LatencyMS = math.Round(m.P95LatencyMS*100) / 100
	m.TrafficTier = classifyTrafficTier(m.RPS)
	m.UpdatedAt = normalizeOTelTimestamp(m.UpdatedAt, now)
	return nil
}

// ParseOTelMetricsPayload auto-detects and parses either standard OTLP/HTTP JSON (`resourceMetrics`)
// or concise Karon JSON batch (`services`) into validated candidates.
func ParseOTelMetricsPayload(raw []byte) ([]parsedOTelCandidate, error) {
	var env otelIngestEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("invalid OTel JSON payload: %w", err)
	}

	hasRM := len(env.ResourceMetrics) > 0 && string(env.ResourceMetrics) != "null"
	hasSvc := len(env.Services) > 0 && string(env.Services) != "null"

	switch {
	case hasRM:
		return parseOTLPResourceMetrics(env.ResourceMetrics)
	case hasSvc:
		return parseConciseOTelServices(env.Services)
	default:
		return nil, fmt.Errorf("payload must contain either 'resourceMetrics' (OTLP/HTTP JSON) or 'services'")
	}
}

func parseConciseOTelServices(raw json.RawMessage) ([]parsedOTelCandidate, error) {
	var inputs []otelSimpleServiceInput
	if err := json.Unmarshal(raw, &inputs); err != nil {
		return nil, fmt.Errorf("invalid services array: %w", err)
	}
	if len(inputs) == 0 {
		return nil, fmt.Errorf("services array must not be empty")
	}
	if len(inputs) > maxOTelBatchServices {
		return nil, fmt.Errorf("batch exceeds maximum %d services", maxOTelBatchServices)
	}

	out := make([]parsedOTelCandidate, 0, len(inputs))
	for _, in := range inputs {
		errRate := 0.0
		if in.ErrorRatePct != nil {
			errRate = *in.ErrorRatePct
		} else if in.ErrorRate != nil {
			errRate = *in.ErrorRate
		}
		m := OTelServiceMetric{
			ServiceName:  in.ServiceName,
			AppID:        in.AppID,
			Environment:  in.Environment,
			RPS:          in.RPS,
			ErrorRatePct: errRate,
			P95LatencyMS: in.P95LatencyMS,
			Source:       firstNonEmpty(in.Source, "karon-json"),
			UpdatedAt:    strings.TrimSpace(in.UpdatedAt),
		}
		if err := validateAndNormalizeOTelMetric(&m); err != nil {
			return nil, err
		}
		out = append(out, parsedOTelCandidate{metric: m})
	}
	return out, nil
}

func parseOTLPResourceMetrics(raw json.RawMessage) ([]parsedOTelCandidate, error) {
	var rms []otlpIngestResourceMetrics
	if err := json.Unmarshal(raw, &rms); err != nil {
		return nil, fmt.Errorf("invalid resourceMetrics array: %w", err)
	}
	if len(rms) == 0 {
		return nil, fmt.Errorf("resourceMetrics must not be empty")
	}
	if len(rms) > maxOTelBatchServices {
		return nil, fmt.Errorf("resourceMetrics exceeds maximum %d entries", maxOTelBatchServices)
	}

	out := make([]parsedOTelCandidate, 0, len(rms))
	for _, rm := range rms {
		attrs := otlpAttrMap(rm.Resource.Attributes)
		svcName := firstNonEmpty(attrs["service.name"], attrs["k8s.deployment.name"], attrs["karon.app_id"])
		if strings.TrimSpace(svcName) == "" {
			continue
		}
		env := firstNonEmpty(attrs["deployment.environment"], attrs["deployment.environment.name"], attrs["env"])
		k8sDep := attrs["k8s.deployment.name"]
		explicitAppID := attrs["karon.app_id"]

		agg := extractOTLPServiceAgg(rm.ScopeMetrics)
		if agg.rps < 0 || agg.p95MS < 0 {
			return nil, fmt.Errorf("service %q reported negative OTLP metric value", svcName)
		}

		m := OTelServiceMetric{
			ServiceName:  svcName,
			AppID:        explicitAppID,
			Environment:  env,
			RPS:          agg.rps,
			ErrorRatePct: agg.errorRatePct,
			P95LatencyMS: agg.p95MS,
			Source:       "otlp",
		}
		if err := validateAndNormalizeOTelMetric(&m); err != nil {
			return nil, err
		}
		out = append(out, parsedOTelCandidate{
			metric:        m,
			k8sDeployment: sanitizeOTelField(k8sDep, 128),
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid resourceMetrics entries with service.name found")
	}
	return out, nil
}

type otlpServiceAgg struct {
	rps          float64
	errorRatePct float64
	p95MS        float64
}

type otlpAggAccumulator struct {
	hasExplicitRPS bool
	explicitRPS    float64
	sumRPS         float64
	sumTotalCalls  float64
	sumErrorCalls  float64
	histRPS        float64
	histTotalCalls float64
	histErrorCalls float64
	hasExplicitErr bool
	explicitErrPct float64
	p95MS          float64
}

func isInvalidOTelNonNegativeFloat(v float64) bool {
	return v < 0 || math.IsNaN(v) || math.IsInf(v, 0)
}

func extractOTLPServiceAgg(scopeMetrics []otlpIngestScopeMetrics) otlpServiceAgg {
	var acc otlpAggAccumulator
	for _, sm := range scopeMetrics {
		for _, m := range sm.Metrics {
			if invalid, ok := acc.processMetric(m); ok {
				return invalid
			}
		}
	}
	return acc.finalize()
}

func (a *otlpAggAccumulator) processMetric(m otlpIngestMetric) (otlpServiceAgg, bool) {
	name := strings.ToLower(strings.TrimSpace(m.Name))
	unit := strings.ToLower(strings.TrimSpace(m.Unit))

	if m.Gauge != nil {
		if invalid, ok := a.processGauge(name, unit, m.Gauge.DataPoints); ok {
			return invalid, true
		}
	}
	if m.Sum != nil && (isOTelCallCountMetric(name) || isOTelRateMetric(name)) {
		if invalid, ok := a.processSum(m.Sum.DataPoints); ok {
			return invalid, true
		}
	}
	if m.Histogram != nil {
		if invalid, ok := a.processHistogram(name, unit, m.Histogram.DataPoints); ok {
			return invalid, true
		}
	}
	return otlpServiceAgg{}, false
}

func (a *otlpAggAccumulator) processGauge(name, unit string, dps []otlpIngestNumberDataPoint) (otlpServiceAgg, bool) {
	for _, dp := range dps {
		v, ok := dp.numericValue()
		if !ok {
			continue
		}
		if invalid, failed := a.applyGaugePoint(name, unit, v); failed {
			return invalid, true
		}
	}
	return otlpServiceAgg{}, false
}

func (a *otlpAggAccumulator) applyGaugePoint(name, unit string, v float64) (otlpServiceAgg, bool) {
	switch {
	case isOTelRateMetric(name):
		if isInvalidOTelNonNegativeFloat(v) {
			return otlpServiceAgg{rps: v}, true
		}
		a.hasExplicitRPS = true
		a.explicitRPS = v
	case isOTelErrorRateMetric(name):
		a.hasExplicitErr = true
		if strings.Contains(name, "ratio") && v >= 0 && v <= 1 {
			a.explicitErrPct = v * 100
		} else {
			a.explicitErrPct = v
		}
	case isOTelLatencyMetric(name):
		ms := convertDurationToMS(v, unit, name, 0)
		if isInvalidOTelNonNegativeFloat(ms) {
			return otlpServiceAgg{p95MS: ms}, true
		}
		if ms > a.p95MS {
			a.p95MS = ms
		}
	}
	return otlpServiceAgg{}, false
}

func (a *otlpAggAccumulator) processSum(dps []otlpIngestNumberDataPoint) (otlpServiceAgg, bool) {
	for _, dp := range dps {
		v, ok := dp.numericValue()
		if !ok {
			continue
		}
		if isInvalidOTelNonNegativeFloat(v) {
			return otlpServiceAgg{rps: v}, true
		}
		winSec := otlpDeltaWindowSeconds(int64(dp.StartTimeUnixNano), int64(dp.TimeUnixNano))
		a.sumRPS += v / winSec
		a.sumTotalCalls += v
		if isOTLPDataPointError(dp.Attributes) {
			a.sumErrorCalls += v
		}
	}
	return otlpServiceAgg{}, false
}

func (a *otlpAggAccumulator) processHistogram(name, unit string, dps []otlpIngestHistogramDataPoint) (otlpServiceAgg, bool) {
	isLatency := isOTelLatencyMetric(name)
	isCountable := isLatency || isOTelCallCountMetric(name)
	for _, dp := range dps {
		cnt, negVal, hasNeg := resolveHistogramCount(dp)
		if hasNeg {
			return otlpServiceAgg{rps: negVal}, true
		}
		if cnt > 0 && isCountable {
			winSec := otlpDeltaWindowSeconds(int64(dp.StartTimeUnixNano), int64(dp.TimeUnixNano))
			a.histRPS += cnt / winSec
			a.histTotalCalls += cnt
			if isOTLPDataPointError(dp.Attributes) {
				a.histErrorCalls += cnt
			}
		}
		if isLatency {
			a.recordHistogramP95(dp, unit, name)
		}
	}
	return otlpServiceAgg{}, false
}

func resolveHistogramCount(dp otlpIngestHistogramDataPoint) (float64, float64, bool) {
	if dp.Count < 0 {
		return 0, float64(dp.Count), true
	}
	var bucketSum float64
	for _, bc := range dp.BucketCounts {
		if bc < 0 {
			return 0, float64(bc), true
		}
		bucketSum += float64(bc)
	}
	if dp.Count > 0 {
		return float64(dp.Count), 0, false
	}
	return bucketSum, 0, false
}

func (a *otlpAggAccumulator) recordHistogramP95(dp otlpIngestHistogramDataPoint, unit, name string) {
	rawP95, maxBound := estimateHistogramP95(dp)
	if rawP95 <= 0 {
		return
	}
	ms := convertDurationToMS(rawP95, unit, name, maxBound)
	if ms > a.p95MS {
		a.p95MS = ms
	}
}

func (a *otlpAggAccumulator) finalize() otlpServiceAgg {
	var agg otlpServiceAgg
	switch {
	case a.hasExplicitRPS:
		agg.rps = a.explicitRPS
	case a.sumTotalCalls > 0:
		agg.rps = a.sumRPS
	case a.histTotalCalls > 0:
		agg.rps = a.histRPS
	}

	switch {
	case a.hasExplicitErr:
		agg.errorRatePct = a.explicitErrPct
	case a.sumTotalCalls > 0:
		agg.errorRatePct = (a.sumErrorCalls / a.sumTotalCalls) * 100.0
	case a.histTotalCalls > 0:
		agg.errorRatePct = (a.histErrorCalls / a.histTotalCalls) * 100.0
	}
	agg.p95MS = a.p95MS
	return agg
}

func otlpAttrMap(attrs []otlpIngestKeyValue) map[string]string {
	out := make(map[string]string, len(attrs))
	for _, kv := range attrs {
		if k := strings.TrimSpace(kv.Key); k != "" {
			out[k] = strings.TrimSpace(kv.Value.asString())
		}
	}
	return out
}

func isOTelRateMetric(name string) bool {
	return strings.Contains(name, "rps") ||
		strings.Contains(name, "request_rate") ||
		strings.Contains(name, "requests_per_second") ||
		strings.Contains(name, "req_per_sec")
}

func isOTelErrorRateMetric(name string) bool {
	return strings.Contains(name, "error_rate") ||
		strings.Contains(name, "error_ratio") ||
		strings.Contains(name, "errors_pct")
}

func isOTelCallCountMetric(name string) bool {
	return name == "calls" ||
		strings.Contains(name, "calls_total") ||
		strings.Contains(name, "requests") ||
		strings.Contains(name, "request.count") ||
		strings.Contains(name, "request_count")
}

func isOTelLatencyMetric(name string) bool {
	return strings.Contains(name, "duration") ||
		strings.Contains(name, "latency")
}

func otlpDeltaWindowSeconds(startNano, endNano int64) float64 {
	if startNano > 0 && endNano > startNano {
		return float64(endNano-startNano) / 1e9
	}
	return 60.0 // Default 60s OTel scrape/export interval when startTimeUnixNano is omitted
}

func isOTLPDataPointError(attrs []otlpIngestKeyValue) bool {
	for _, kv := range attrs {
		k := strings.ToLower(strings.TrimSpace(kv.Key))
		val := strings.TrimSpace(kv.Value.asString())
		switch k {
		case "http.response.status_code", "http.status_code", "status_code":
			if code, err := strconv.Atoi(val); err == nil && code >= 500 {
				return true
			}
			if strings.HasPrefix(val, "5") && len(val) == 3 {
				return true
			}
		case "status.code", "otel.status_code":
			u := strings.ToUpper(val)
			if u == "STATUS_CODE_ERROR" || u == "ERROR" || u == "2" {
				return true
			}
		case "error":
			if strings.EqualFold(val, "true") || val == "1" {
				return true
			}
		}
	}
	return false
}

func estimateHistogramP95(dp otlpIngestHistogramDataPoint) (float64, float64) {
	if len(dp.BucketCounts) == 0 || len(dp.ExplicitBounds) == 0 {
		if dp.Count > 0 && dp.Sum != nil {
			return float64(*dp.Sum) / float64(dp.Count), 0
		}
		return 0, 0
	}
	var total float64
	for _, bc := range dp.BucketCounts {
		if bc > 0 {
			total += float64(bc)
		}
	}
	if total <= 0 {
		return 0, 0
	}
	maxBound := float64(dp.ExplicitBounds[len(dp.ExplicitBounds)-1])
	target := total * 0.95
	var cum float64
	for i, bc := range dp.BucketCounts {
		count := float64(bc)
		prevCum := cum
		cum += count
		if cum >= target && count > 0 {
			if i < len(dp.ExplicitBounds) {
				upper := float64(dp.ExplicitBounds[i])
				lower := 0.0
				if i > 0 {
					lower = float64(dp.ExplicitBounds[i-1])
				}
				frac := (target - prevCum) / count
				if frac < 0 {
					frac = 0
				} else if frac > 1 {
					frac = 1
				}
				return lower + frac*(upper-lower), maxBound
			}
			// Overflow (+Inf) bucket
			if dp.Max != nil && float64(*dp.Max) > maxBound {
				return float64(*dp.Max), maxBound
			}
			return maxBound, maxBound
		}
	}
	return maxBound, maxBound
}

func convertDurationToMS(val float64, unit, metricName string, maxBound float64) float64 {
	switch unit {
	case "s", "sec", "seconds":
		return val * 1000.0
	case "ms", "milliseconds":
		return val
	case "us", "µs", "microseconds":
		return val / 1000.0
	case "ns", "nanoseconds":
		return val / 1e6
	default:
		// OTel semantic conventions v1.23+ use seconds for http.server.request.duration / rpc.server.duration.
		if (strings.Contains(metricName, "http.server.request.duration") || strings.Contains(metricName, "rpc.server.duration")) && maxBound > 0 && maxBound <= 30 {
			return val * 1000.0
		}
		return val
	}
}

// --- App Correlation & Persistence ---

type appCorrEntry struct {
	id   string
	name string
	env  string
	team string
	slug string
}

func normalizeOTelSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func (s *Store) loadTenantAppCorrelationIndex(ctx context.Context, tenantID string) []appCorrEntry {
	rows, err := s.query(ctx, `SELECT id, name, environment, team FROM apps WHERE tenant_id = ? ORDER BY id ASC`, tenantID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var list []appCorrEntry
	for rows.Next() {
		var e appCorrEntry
		if rows.Scan(&e.id, &e.name, &e.env, &e.team) == nil {
			e.slug = normalizeOTelSlug(e.name)
			list = append(list, e)
		}
	}
	return list
}

func correlateOTelCandidate(cand parsedOTelCandidate, apps []appCorrEntry) *appCorrEntry {
	if len(apps) == 0 {
		return nil
	}
	// 1. Explicit app_id match (exact or case-insensitive)
	if explicit := strings.TrimSpace(cand.metric.AppID); explicit != "" {
		for i := range apps {
			if strings.EqualFold(apps[i].id, explicit) {
				return &apps[i]
			}
		}
	}
	// 2. Exact service.name::environment match against app.id
	if cand.metric.Environment != "" {
		wantID := makeAppID(cand.metric.ServiceName, cand.metric.Environment)
		for i := range apps {
			if strings.EqualFold(apps[i].id, wantID) {
				return &apps[i]
			}
		}
	}
	// 3. Exact name match (preferring environment match when supplied)
	var nameFallback *appCorrEntry
	for i := range apps {
		if strings.EqualFold(apps[i].name, cand.metric.ServiceName) {
			if cand.metric.Environment != "" && strings.EqualFold(apps[i].env, cand.metric.Environment) {
				return &apps[i]
			}
			if nameFallback == nil {
				nameFallback = &apps[i]
			}
		}
	}
	if nameFallback != nil {
		return nameFallback
	}
	// 4. Normalized slug match on service_name or k8s.deployment.name
	svcSlug := normalizeOTelSlug(cand.metric.ServiceName)
	k8sSlug := normalizeOTelSlug(cand.k8sDeployment)
	var slugFallback *appCorrEntry
	for i := range apps {
		if apps[i].slug == "" {
			continue
		}
		if (svcSlug != "" && apps[i].slug == svcSlug) || (k8sSlug != "" && apps[i].slug == k8sSlug) {
			if cand.metric.Environment != "" && strings.EqualFold(apps[i].env, cand.metric.Environment) {
				return &apps[i]
			}
			if slugFallback == nil {
				slugFallback = &apps[i]
			}
		}
	}
	return slugFallback
}

// UpsertOTelServiceMetrics persists a batch of validated OTel service metrics for the active tenant,
// automatically correlating each service to a Karon application and invalidating materialized rollups.
func (s *Store) UpsertOTelServiceMetrics(ctx context.Context, candidates []parsedOTelCandidate) (*OTelIngestResponse, error) {
	if len(candidates) == 0 {
		return nil, fmt.Errorf("at least one service metric is required")
	}
	tenantID := TenantFromContext(ctx)
	apps := s.loadTenantAppCorrelationIndex(ctx, tenantID)
	now := time.Now().UTC()

	// Deduplicate within the same batch by service_name (last wins) while preserving order.
	dedupIdx := make(map[string]int, len(candidates))
	resolved := make([]OTelServiceMetric, 0, len(candidates))
	for _, cand := range candidates {
		m := cand.metric
		if err := validateAndNormalizeOTelMetricAt(&m, now); err != nil {
			return nil, err
		}
		if matched := correlateOTelCandidate(cand, apps); matched != nil {
			m.AppID = matched.id
			m.AppName = matched.name
			m.Team = matched.team
			if m.Environment == "" {
				m.Environment = matched.env
			}
		}
		if idx, exists := dedupIdx[m.ServiceName]; exists {
			resolved[idx] = m
		} else {
			dedupIdx[m.ServiceName] = len(resolved)
			resolved = append(resolved, m)
		}
	}

	err := s.WithTenantTx(ctx, func(tx *sql.Tx) error {
		const upsertSQL = `
			INSERT INTO otel_service_metrics (
				tenant_id, service_name, app_id, environment, rps, error_rate_pct, p95_latency_ms, source, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(tenant_id, service_name) DO UPDATE SET
				app_id = excluded.app_id,
				environment = excluded.environment,
				rps = excluded.rps,
				error_rate_pct = excluded.error_rate_pct,
				p95_latency_ms = excluded.p95_latency_ms,
				source = excluded.source,
				updated_at = excluded.updated_at
		`
		stmt, perr := tx.PrepareContext(ctx, rebindSQL(s.dialect, upsertSQL))
		if perr != nil {
			return fmt.Errorf("prepare otel_service_metrics upsert: %w", perr)
		}
		defer stmt.Close()
		for _, m := range resolved {
			if _, eerr := stmt.ExecContext(ctx, tenantID, m.ServiceName, m.AppID, m.Environment, m.RPS, m.ErrorRatePct, m.P95LatencyMS, m.Source, m.UpdatedAt); eerr != nil {
				return fmt.Errorf("upsert otel metric %s: %w", m.ServiceName, eerr)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	s.MarkRollupsDirty(ctx)

	correlated := 0
	for _, m := range resolved {
		if m.AppID != "" {
			correlated++
		}
	}
	return &OTelIngestResponse{
		Ingested:   len(resolved),
		Correlated: correlated,
		Services:   resolved,
	}, nil
}

// ListOTelServices returns active (non-stale within OTelMetricsTTL) OTel service metrics
// strictly scoped to acc.AllowedTeams when RBAC team scoping is active.
func (s *Store) ListOTelServices(ctx context.Context, acc AccessContext) (*OTelServicesResponse, error) {
	tenantID := TenantFromContext(ctx)
	ttl := s.EffectiveOTelMetricsTTL()
	cutoff := time.Now().UTC().Add(-ttl)

	rows, err := s.query(ctx, `
		SELECT o.service_name, o.app_id, COALESCE(a.name, ''), COALESCE(a.team, ''),
		       COALESCE(NULLIF(o.environment, ''), COALESCE(a.environment, '')),
		       o.rps, o.error_rate_pct, o.p95_latency_ms, o.source, o.updated_at
		FROM otel_service_metrics o
		LEFT JOIN apps a ON o.app_id = a.id AND a.tenant_id = o.tenant_id
		WHERE o.tenant_id = ?
		ORDER BY o.rps DESC, o.service_name ASC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	services := []OTelServiceMetric{}
	correlatedCount := 0
	highTrafficCount := 0
	for rows.Next() {
		var m OTelServiceMetric
		if err := rows.Scan(
			&m.ServiceName, &m.AppID, &m.AppName, &m.Team, &m.Environment,
			&m.RPS, &m.ErrorRatePct, &m.P95LatencyMS, &m.Source, &m.UpdatedAt,
		); err != nil {
			return nil, err
		}
		// Fail-closed TTL check: unparseable or expired timestamps are treated as stale.
		ts, perr := parseOTelTimestamp(m.UpdatedAt)
		if perr != nil || ts.Before(cutoff) {
			continue
		}
		if acc.IsTeamScoped() {
			if m.AppID == "" || !acc.CanAccessTeam(m.Team) {
				continue
			}
		}
		m.TrafficTier = classifyTrafficTier(m.RPS)
		if m.AppID != "" {
			correlatedCount++
		}
		if m.TrafficTier == "high" {
			highTrafficCount++
		}
		services = append(services, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return &OTelServicesResponse{
		Services:         services,
		Total:            len(services),
		CorrelatedCount:  correlatedCount,
		HighTrafficCount: highTrafficCount,
		TTLSeconds:       int64(ttl.Seconds()),
	}, nil
}

type appOTelAgg struct {
	serviceName  string
	rps          float64
	errorRatePct float64
	p95LatencyMS float64
	trafficTier  string
}

// loadActiveOTelByApp returns active OTel metrics aggregated per app_id plus the earliest updated_at timestamp.
func (s *Store) loadActiveOTelByApp(ctx context.Context, tenantID string) (map[string]appOTelAgg, time.Time) {
	out := map[string]appOTelAgg{}
	ttl := s.EffectiveOTelMetricsTTL()
	cutoff := time.Now().UTC().Add(-ttl)

	rows, err := s.query(ctx, `
		SELECT service_name, app_id, rps, error_rate_pct, p95_latency_ms, updated_at
		FROM otel_service_metrics
		WHERE tenant_id = ? AND app_id != ''
		ORDER BY rps DESC, service_name ASC
	`, tenantID)
	if err != nil {
		return out, time.Time{}
	}
	defer rows.Close()

	type accum struct {
		serviceName string
		totalRPS    float64
		weightedErr float64
		maxErr      float64
		maxP95      float64
	}
	accMap := map[string]*accum{}
	var earliest time.Time

	for rows.Next() {
		var svc, appID, updatedAt string
		var rps, errPct, p95 float64
		if rows.Scan(&svc, &appID, &rps, &errPct, &p95, &updatedAt) != nil {
			continue
		}
		// Fail-closed TTL check: unparseable or expired timestamps are treated as stale.
		ts, perr := parseOTelTimestamp(updatedAt)
		if perr != nil || ts.Before(cutoff) {
			continue
		}
		if earliest.IsZero() || ts.Before(earliest) {
			earliest = ts
		}
		a, ok := accMap[appID]
		if !ok {
			a = &accum{serviceName: svc}
			accMap[appID] = a
		}
		a.totalRPS += rps
		a.weightedErr += rps * errPct
		if errPct > a.maxErr {
			a.maxErr = errPct
		}
		if p95 > a.maxP95 {
			a.maxP95 = p95
		}
	}

	appIDs := make([]string, 0, len(accMap))
	for aid := range accMap {
		appIDs = append(appIDs, aid)
	}
	sort.Strings(appIDs)
	for _, aid := range appIDs {
		a := accMap[aid]
		errRate := a.maxErr
		if a.totalRPS > 0 {
			errRate = a.weightedErr / a.totalRPS
		}
		rps := math.Round(a.totalRPS*100) / 100
		out[aid] = appOTelAgg{
			serviceName:  a.serviceName,
			rps:          rps,
			errorRatePct: math.Round(errRate*100) / 100,
			p95LatencyMS: math.Round(a.maxP95*100) / 100,
			trafficTier:  classifyTrafficTier(rps),
		}
	}
	return out, earliest
}

func parseOTelTimestamp(raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, fmt.Errorf("empty OTel timestamp")
	}
	if t, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, trimmed)
}

// --- HTTP Handlers for OTel Metrics Ingestion & Listing ---

func (s *Server) authenticateOTelIngest(w http.ResponseWriter, r *http.Request) (*http.Request, string, string, bool) {
	certCN, certOK := verifiedClientCertIdentity(r)

	// Multi-tenant SaaS control plane hooks take precedence when configured.
	if s.ingestAuth != nil || s.readAuth != nil {
		return s.authenticateOTelCloud(w, r, certCN)
	}

	// OSS / single-tenant mode:
	// 1. Authenticated OIDC admin session (when SSO is enabled and user session is present).
	if actor, role, handled, ok := s.authenticateOTelOIDCSession(w, r); handled {
		return r, actor, role, ok
	}

	// 2 & 3. Enforce mTLS client certificate independently before checking APIKey (matching POST /api/v1/snapshots).
	if actor, role, handled, ok := s.authenticateOTelAgentCreds(w, r, certCN, certOK); handled {
		return r, actor, role, ok
	}

	// 4. Reject unauthenticated callers if OIDC or ReadAPIKey is configured.
	if s.auth.Enabled() || s.readAPIKey != "" {
		writeError(w, http.StatusUnauthorized, "ingest API key or admin authentication required for OTel metrics")
		return r, "", "", false
	}

	// 5. Open / Demo mode: still honor RBAC demo role restrictions (deny security_auditor / team_member).
	acc := s.accessContext(r)
	if !acc.CanAdmin {
		writeError(w, http.StatusForbidden, "current RBAC role ("+acc.Role+") cannot ingest OTel metrics; admin role required")
		return r, "", "", false
	}
	return r, s.requestActor(r), acc.Role, true
}

func (s *Server) authenticateOTelCloud(w http.ResponseWriter, r *http.Request, certCN string) (*http.Request, string, string, bool) {
	if s.ingestAuth != nil {
		if tid, actor, ok, _ := s.ingestAuth(r); ok {
			return r.WithContext(WithTenant(r.Context(), tid)), firstNonEmpty(actor, certCN, "otel-collector"), "agent", true
		}
	}
	if s.readAuth != nil {
		if tid, user, acc, ok, _ := s.readAuth(r); ok && acc != nil && acc.CanAdmin {
			ctx := WithTenant(r.Context(), tid)
			if user != nil {
				ctx = context.WithValue(ctx, cloudAuthUserCtxKey{}, user)
			}
			ctx = context.WithValue(ctx, cloudAccessCtxKey{}, *acc)
			actor := "admin"
			if user != nil && user.Email != "" {
				actor = user.Email
			}
			return r.WithContext(ctx), actor, acc.Role, true
		}
	}
	s.recordOTelAuthDenied(r, firstNonEmpty(certCN, "anonymous-otel"), "invalid_otel_ingest_auth")
	writeError(w, http.StatusUnauthorized, "ingest API key or admin authentication required for OTel metrics")
	return r, "", "", false
}

func (s *Server) authenticateOTelOIDCSession(w http.ResponseWriter, r *http.Request) (string, string, bool, bool) {
	if !s.auth.Enabled() {
		return "", "", false, false
	}
	user := s.auth.CurrentUser(r)
	if user == nil {
		return "", "", false, false
	}
	if _, _, revoked := s.store.ResolveSCIMAccess(r.Context(), user.Email); revoked {
		writeError(w, http.StatusForbidden, "account deprovisioned via SCIM")
		return "", "", true, false
	}
	acc := s.accessContext(r)
	if !acc.CanAdmin {
		writeError(w, http.StatusForbidden, "current RBAC role ("+acc.Role+") cannot ingest OTel metrics; admin role or ingest API key required")
		return "", "", true, false
	}
	return user.Email, acc.Role, true, true
}

func (s *Server) authenticateOTelAgentCreds(w http.ResponseWriter, r *http.Request, certCN string, certOK bool) (string, string, bool, bool) {
	if s.requireAgentMTLS {
		if !certOK {
			s.recordOTelAuthDenied(r, "anonymous-otel", "missing_or_unverified_mtls_client_cert")
			writeError(w, http.StatusUnauthorized, "valid mTLS client certificate required for OTel metrics ingestion")
			return "", "", true, false
		}
		if s.apiKey == "" {
			return "mtls:" + firstNonEmpty(certCN, "otel-collector"), "agent", true, true
		}
	}
	if s.apiKey == "" {
		return "", "", false, false
	}
	if validBearerToken(r.Header.Get("Authorization"), s.apiKey) {
		actor := "otel-collector"
		if certOK && certCN != "" {
			actor = "mtls:" + certCN
		}
		return actor, "agent", true, true
	}
	s.recordOTelAuthDenied(r, firstNonEmpty(certCN, "anonymous-otel"), "invalid_api_key")
	writeError(w, http.StatusUnauthorized, "invalid api key")
	return "", "", true, false
}

func (s *Server) recordOTelAuthDenied(r *http.Request, actor, reason string) {
	s.audit.Record(AuditEvent{
		Action: "auth.denied", Actor: actor,
		SourceIP: requestSourceIP(r), Target: "POST /api/v1/otel/metrics", Status: "denied",
		Details: map[string]any{"reason": reason},
	})
}

func (s *Server) handleIngestOTelMetrics(w http.ResponseWriter, r *http.Request) {
	authedReq, actor, role, ok := s.authenticateOTelIngest(w, r)
	if !ok {
		return
	}
	r = authedReq

	wireLimited := &io.LimitedReader{R: r.Body, N: maxOTelBodyBytes + 1}
	var reader io.Reader = wireLimited
	var decompLimited *io.LimitedReader
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(wireLimited)
		if err != nil {
			if wireLimited.N == 0 {
				writeError(w, http.StatusRequestEntityTooLarge, "OTel metrics payload exceeds 4 MiB limit")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		defer gz.Close()
		decompLimited = &io.LimitedReader{R: gz, N: maxOTelBodyBytes + 1}
		reader = decompLimited
	}
	body, err := io.ReadAll(reader)
	if wireLimited.N == 0 || (decompLimited != nil && decompLimited.N == 0) || int64(len(body)) > maxOTelBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "OTel metrics payload exceeds 4 MiB limit")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed reading OTel metrics body: "+err.Error())
		return
	}

	candidates, err := ParseOTelMetricsPayload(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	resp, err := s.store.UpsertOTelServiceMetrics(r.Context(), candidates)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store OTel metrics: "+err.Error())
		return
	}

	s.audit.Record(AuditEvent{
		Action:   "otel.metrics_ingested",
		Actor:    actor,
		Role:     role,
		SourceIP: requestSourceIP(r),
		Target:   TenantFromContext(r.Context()),
		Status:   "ok",
		Details: map[string]any{
			"ingested":   resp.Ingested,
			"correlated": resp.Correlated,
		},
	})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListOTelServices(w http.ResponseWriter, r *http.Request) {
	resp, err := s.store.ListOTelServices(r.Context(), s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
