---
title: "Spotting live Ollama and vLLM models on production hosts without touching GPUs"
subtitle: "How karon-agent probes loopback /api/ps, /v1/models, and vLLM /metrics with strict SSRF guards, emits CycloneDX ML-BOMs, and handles OLLAMA_KEEP_ALIVE=-1 honestly."
published: false
description: "Why proxy gateways and disk scans miss local Ollama and vLLM inference servers, and how Karon's opt-in loopback probe classifies active, queued, warm, and indefinitely pinned models in CycloneDX ML-BOMs."
tags: ai, security, golang, devsecops
canonical_url: https://karon.hashnode.dev/spotting-live-ollama-and-vllm-models-on-production-hosts-without-touching-gpus
---

Outbound proxy logs catch calls to `api.openai.com` and `api.anthropic.com`. They see nothing when a service talks to `ollama serve` on `127.0.0.1:11434` or a `vllm` container listening on port `8000` inside a private VPC subnet.

Disk scanning for `.gguf` and `.safetensors` files leaves a different blind spot. A shared GPU host can hold ten downloaded models in `~/.ollama/models` or a HuggingFace cache while only one model sits in VRAM serving production requests. If a vulnerability lands in a serving runtime, or compliance asks which weights are actually running in production, a directory listing cannot separate cold cache files from live inference workloads.

We added opt-in local model probing to [Karon](https://github.com/karon-sh/karon) (`karon-agent`, Apache-2.0, single static zero-CGO Go binary under `10 MiB` RAM) without linking NVML, invoking `nvidia-smi`, or touching GPU drivers. After we shipped the first version, community feedback from `@Killa_RunaX` on X exposed three state-classification bugs in our assumptions about Ollama and vLLM. Fixing those bugs shaped the current probe in `internal/agent/ai_vram_probe.go`.

## Passive process discovery and pickle checks come first

Before sending any HTTP request, `karon-agent` inspects running processes passively in `internal/agent/ai_runtime.go`. It recognizes `ollama`, `tritonserver`, `text-generation-launcher`, `text-generation-router`, `llama-server`, `llama-cli`, `vllm.entrypoints`, `litellm`, and vector databases (`qdrant`, `milvus`, `weaviate`, `chromadb`) from executable paths and command lines.

Extracting model names from process arguments has one common trap. Many Python workloads start as `python3 -m vllm.entrypoints.openai.api_server --model meta-llama/Llama-3.1-8B-Instruct`. A naive parser that checks `-m` first returns `vllm.entrypoints.openai.api_server` as the model name. `ExtractAIModelIdentifier` runs two passes: explicit long flags (`--model`, `--model-id`, `--model-path`, `--model-repository`, and underscore variants) always win, and `-m` is ignored whenever the binary starts with `python`.

Passive discovery also runs two runtime posture checks in `internal/agent/posture.go`:

1. `shadow-ai-exposed` flags `ollama`, `vllm`, `llama-cpp`, `triton`, `tgi`, or `litellm` when any listening port (`11434`, `8000`, `8001`, `8080`, `3000`, `4000`) binds beyond loopback (`0.0.0.0`, `::`, or a routable interface).
2. `unsafe-ml-pickle` flags Python and AI runtimes referencing `.pickle`, `.pkl`, `.pth`, or `.pt` weights in their command line, entrypoint, or served directory (capped at the first 100 entries). Extensions are checked longest-first so `.pth` is never double-counted as `.pt`, URLs containing `://` are skipped, and suffix matching avoids false positives on arbitrary substrings containing `.pt`.

For CLI-specified weights and HuggingFace repo slugs, `ExtractMLBOMComponents` emits CycloneDX `machine-learning-model` entries using `pkg:huggingface/<org>/<repo>` for `org/model` slugs and `pkg:generic/ml-model/<filename>` for local weight files.

That works for vLLM or `llama-server` when the model appears in `argv`. It fails completely for `ollama serve`, whose command line carries zero model names because Ollama loads and unloads models dynamically over HTTP.

## Why VRAM probing is opt-in and loopback-only

Even a read-only `GET` to localhost is more invasive than reading `/proc`. Some operators forbid host agents from opening local TCP sockets to application ports, so `karon-agent` keeps `Scan.ProbeAIVRAM` off by default. You enable it explicitly with `--probe-ai-vram` or `KARON_PROBE_AI_VRAM=true`.

When enabled, `ProbeAIVRAM` inspects only processes already classified as `ollama`, `vllm`, `tgi`, or `litellm` (plus Python processes whose command line contains `vllm`). For Ollama, it targets `/api/ps` on the process's discovered listening ports, defaulting to `11434`. For vLLM, TGI, and LiteLLM, it targets `/v1/models` on discovered listening ports.

Because a host agent runs near sensitive infrastructure, every probe URL passes through `ValidateLoopbackProbeURL` before any socket opens:

```go
func ValidateLoopbackProbeURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("ai vram probe: invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("ai vram probe: disallowed scheme %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("ai vram probe: embedded userinfo disallowed")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("ai vram probe: empty host")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("ai vram probe: non-loopback host %q rejected", host)
	}
	if addr == netip.MustParseAddr("127.0.0.1") || addr == netip.MustParseAddr("::1") {
		return nil
	}
	return fmt.Errorf("ai vram probe: non-loopback IP %q rejected", host)
}
```

Four client-level guardrails back up that URL check in `buildHardenedLoopbackProbeClient` and `fetchLoopbackBody`:

- `http.Transport.Proxy` is explicitly `nil` so corporate `HTTP_PROXY` variables can never route a localhost probe off the machine.
- `CheckRedirect` always returns an error (`ai vram probe: redirects disabled`), preventing a local proxy from bouncing the agent toward `169.254.169.254` or an internal admin API.
- Requests are capped at `1500ms` (`defaultAIVRAMProbeTimeout`) with `DisableKeepAlives: true`.
- Responses are bounded to `256 KiB` via `io.LimitReader(resp.Body, maxBytes+1)`. Any body exceeding `256 KiB` is rejected cleanly instead of blowing past the agent's `<10 MiB` RAM ceiling.

When a process binds only `[::1]:11434`, `resolveProbeHost` inspects `p.ListeningBindings` and dials `[::1]` instead of failing on IPv4 `127.0.0.1`.

## Three edge cases caught by production review

The first release stamped `karon:serving_now=true` and `karon:vram_bytes=<N>` whenever `/api/ps` or `/v1/models` returned a model. After sharing the implementation on X, `@Killa_RunaX` pointed out three ways that single boolean misleads operators in real deployments.

### 1. Stale booleans without probe and expiry timestamps

Ollama evicts idle models after its keep-alive timer expires (five minutes by default). If an agent sweeps every 15 minutes and only writes `karon:serving_now=true`, a downstream dashboard or compliance report cannot tell whether that model was observed 10 seconds ago or 14 minutes ago, or whether its Ollama keep-alive window already closed.

We added two UTC RFC3339 properties to every probed ML-BOM component in `applyServingModelProperties`:

- `karon:vram_probed_at` records the exact UTC timestamp of the loopback probe.
- `karon:vram_expires_at` records Ollama's normalized `expires_at` value when valid and non-zero.

Malformed timestamps and Go zero-time values (`0001-01-01T00:00:00Z`) are dropped cleanly by `normalizeRFC3339Timestamp` without failing the rest of the component enrichment.

### 2. vLLM models with zero running requests can still have a queue

For vLLM processes only (`isVLLMProcess(p)`), `ProbeAIVRAM` makes a second loopback `GET` to `/metrics` on the same port and parses Prometheus exposition text in `parseVLLMMetrics`. Ollama and TGI never receive `/metrics` requests.

Our first attempt checked `vllm:num_requests_running > 0` for `active` and treated `running == 0` as `idle_warm`. That broke on a subtle real-world state: when a vLLM worker pauses decoding during prefill scheduling, preemption, or swap-in, `vllm:num_requests_running` can read `0` while `vllm:num_requests_waiting` is greater than `0`. Calling a queued GPU server idle gives an operator the opposite signal they need before draining a node.

`classifyVLLMServingState` now separates all three states explicitly:

```go
func classifyVLLMServingState(metrics vllmModelMetrics) string {
	switch {
	case metrics.HasRunning && metrics.Running > 0:
		return "active"
	case metrics.HasWaiting && metrics.Waiting > 0:
		return "queued"
	case metrics.HasRunning:
		return "idle_warm"
	default:
		return ""
	}
}
```

Parsing `/metrics` in pure Go without importing a Prometheus client library required handling a few real exposition quirks documented in `internal/agent/ai_vram_probe_test.go`:

- vLLM emits colon-separated names (`vllm:num_requests_running`), while some proxies and adapters normalize colons to underscores (`vllm_num_requests_running`). The parser accepts both.
- Multi-engine deployments emit separate series per engine (`engine="0"`, `engine="1"`), so `vllmMetricsSnapshot.record` sums counts per `model_name`.
- Label values can contain escaped quotes or closing braces (`other="x}y"`), so `extractPrometheusLabels` scans quote-aware instead of splitting on the first `}`.
- `NaN`, `+Inf`, and negative gauge values are discarded.
- If `/metrics` returns HTTP `404`, redirects, or exceeds the `256 KiB` cap, `fetchVLLMMetrics` fails silently and the `/v1/models` component keeps `karon:serving_now=true` and `karon:vram_probed_at` intact.

### 3. Being honest about OLLAMA_KEEP_ALIVE=-1

Many production Ollama hosts set `OLLAMA_KEEP_ALIVE=-1` to pin weights in VRAM permanently and avoid cold-start latency. Depending on the Ollama release, `/api/ps` represents an indefinite keep-alive by omitting `expires_at`, returning Go's zero time (`0001-01-01T00:00:00Z`), or returning a far-future timestamp such as `2318-04-11T23:47:16.854775807Z`.

Our initial code detected those indefinite expiries and classified them as `karon:serving_state=idle_warm`. `@Killa_RunaX` caught the flaw right away: Ollama's `/api/ps` endpoint does not expose an in-flight request counter. An indefinitely pinned model might have served zero requests all week, or it might be handling 30 concurrent completions right now. Calling it `idle_warm` was a guess dressed up as telemetry.

We updated `classifyOllamaKeepAlive` to distinguish timed windows from pinned residency without pretending to know Ollama's request queue depth:

```go
func classifyOllamaKeepAlive(expiresAt string, now time.Time) (keepAlive string, servingState string) {
	trimmed := strings.TrimSpace(expiresAt)
	if trimmed == "" {
		return "indefinite", "loaded_indefinite"
	}
	parsed, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil {
		return "", ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.UTC().AddDate(ollamaKeepAliveIndefiniteYears, 0, 0)
	if parsed.IsZero() || parsed.Year() <= 1 || parsed.Year() >= ollamaKeepAliveIndefiniteYear || !parsed.Before(cutoff) {
		return "indefinite", "loaded_indefinite"
	}
	return "timed", "warm_timed"
}
```

The 10-year cutoff and year `>= 2100` check catch every Ollama release's sentinel representation of `OLLAMA_KEEP_ALIVE=-1`. When that fires, Karon emits `karon:vram_keep_alive=indefinite` and `karon:serving_state=loaded_indefinite` instead of claiming the model is idle.

## What lands in the CycloneDX ML-BOM

When `ProbeAIVRAM` matches an existing `machine-learning-model` component (by model name, basename, and `karon:app`), it enriches it in place. For dynamic servers like Ollama where the model never appeared in `argv`, `applyServingModelToBOM` appends a new `machine-learning-model` component tagged with `karon:scanner=karon-ai-vram-probe`.

Here is the full property matrix emitted across Ollama and vLLM:

| Property | Ollama timed (`5m`) | Ollama pinned (`-1`) | vLLM (`/v1/models` + `/metrics`) |
| --- | --- | --- | --- |
| `karon:serving_now` | `true` | `true` | `true` |
| `karon:loaded_in_memory` | `true` | `true` | `true` |
| `karon:vram_bytes` | Exact `size_vram` bytes | Exact `size_vram` bytes | Omitted (not in `/v1/models`) |
| `karon:vram_probed_at` | UTC RFC3339 | UTC RFC3339 | UTC RFC3339 |
| `karon:vram_expires_at` | UTC RFC3339 | Far-future RFC3339 or omitted on zero/empty | Omitted |
| `karon:vram_keep_alive` | `timed` | `indefinite` | Omitted |
| `karon:serving_state` | `warm_timed` | `loaded_indefinite` | `active`, `queued`, or `idle_warm` |
| `karon:vllm_requests_running` | Omitted | Omitted | Integer gauge sum |
| `karon:vllm_requests_waiting` | Omitted | Omitted | Integer gauge sum |

You can inspect what Karon sees on any Linux or macOS host running Ollama or vLLM with a single local dry run that writes nothing to disk and sends nothing over the network:

```bash
git clone https://github.com/karon-sh/karon.git
cd karon
make build

./bin/karon-agent --once --dry-run --probe-ai-vram | \
  jq '[.sbom.components[] | select(.type == "machine-learning-model")]'
```

## Constraints worth keeping in mind

Two limits remain deliberate trade-offs of staying zero-CGO and strictly read-only. First, if a local inference server requires a bearer token even on `127.0.0.1` (for example, a vLLM server started with `--api-key`), Karon does not hunt for credentials in `/proc/<pid>/environ`; `/v1/models` returns `401` and the agent falls back to passive CLI model extraction. Second, for `OLLAMA_KEEP_ALIVE=-1`, determining true request activity still requires reverse-proxy metrics or OpenTelemetry traffic correlation (`POST /api/v1/otel/metrics`) until Ollama exposes an active request gauge on `/api/ps`.

Every line of the probe and test suite lives in the Apache-2.0 repository:

- Source code: [`internal/agent/ai_vram_probe.go`](https://github.com/karon-sh/karon/blob/main/internal/agent/ai_vram_probe.go) and [`internal/agent/ai_runtime.go`](https://github.com/karon-sh/karon/blob/main/internal/agent/ai_runtime.go)
- Unit and SSRF tests: [`internal/agent/ai_vram_probe_test.go`](https://github.com/karon-sh/karon/blob/main/internal/agent/ai_vram_probe_test.go)
- Repository and docs: [https://github.com/karon-sh/karon](https://github.com/karon-sh/karon) and [https://karon.sh](https://karon.sh)
