package agent

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

var (
	reAIModelFlag = regexp.MustCompile(`(?:--model(?:[_-](?:name|id|path|repository))?)\s*=?\s*([^\s'"]+)`)
	reGGUFFile    = regexp.MustCompile(`(?i)([^\s/\\]+\.(?:gguf|safetensors|onnx|pt|pth|pkl))`)
)

type aiRuntimeSpec struct {
	runtime   string
	framework string
	flag      string
}

var aiExactBinarySpecs = map[string]aiRuntimeSpec{
	"ollama":                   {runtime: "ollama", framework: "Ollama LLM Server", flag: "--version"},
	"tritonserver":             {runtime: "triton", framework: "NVIDIA Triton Inference Server", flag: "--version"},
	"text-generation-launcher": {runtime: "tgi", framework: "HuggingFace TGI", flag: "--version"},
	"text-generation-router":   {runtime: "tgi", framework: "HuggingFace TGI", flag: "--version"},
	"llama-server":             {runtime: "llama-cpp", framework: "llama.cpp Server", flag: "--version"},
	"llama-cli":                {runtime: "llama-cpp", framework: "llama.cpp Server", flag: "--version"},
	"qdrant":                   {runtime: "qdrant", framework: "Qdrant Vector DB", flag: "--version"},
	"milvus":                   {runtime: "milvus", framework: "Milvus Vector DB", flag: "--version"},
	"weaviate":                 {runtime: "weaviate", framework: "Weaviate Vector DB", flag: "--version"},
}

// classifyAIRuntime detects live AI/LLM inference servers and vector databases:
// Ollama, vLLM, NVIDIA Triton, HuggingFace TGI, llama.cpp, LiteLLM, Qdrant, Milvus, Weaviate, ChromaDB.
func (c *ProcessCrawler) classifyAIRuntime(pi *model.ProcessInfo, exeBase, baseName, cmdline string, args []string) bool {
	lowCmd := strings.ToLower(cmdline)
	lowExe := strings.ToLower(exeBase)
	lowName := strings.ToLower(baseName)

	if spec, ok := lookupAIExactBinarySpec(lowExe, lowName); ok {
		return c.applyAIRuntimeSpec(pi, spec, cmdline, args)
	}
	if spec, ok := matchAICmdlineSpec(lowExe, lowName, lowCmd); ok {
		return c.applyAIRuntimeSpec(pi, spec, cmdline, args)
	}
	return c.classifyStandaloneMCPServer(pi, lowExe, lowName, exeBase, baseName, cmdline, args)
}

func lookupAIExactBinarySpec(lowExe, lowName string) (aiRuntimeSpec, bool) {
	if spec, ok := aiExactBinarySpecs[lowExe]; ok {
		return spec, true
	}
	switch lowName {
	case "ollama", "tritonserver", "text-generation-launcher", "llama-server", "qdrant", "milvus", "weaviate":
		return aiExactBinarySpecs[lowName], true
	}
	return aiRuntimeSpec{}, false
}

func matchAICmdlineSpec(lowExe, lowName, lowCmd string) (aiRuntimeSpec, bool) {
	if strings.Contains(lowCmd, "vllm.entrypoints") || lowExe == "vllm" || lowName == "vllm" {
		return aiRuntimeSpec{runtime: "vllm", framework: "vLLM Inference Engine", flag: "--version"}, true
	}
	if strings.Contains(lowCmd, "litellm") && (strings.Contains(lowCmd, "--port") || strings.Contains(lowCmd, "--config") || lowExe == "litellm") {
		return aiRuntimeSpec{runtime: "litellm", framework: "LiteLLM AI Proxy", flag: "--version"}, true
	}
	if strings.Contains(lowCmd, "chromadb") || (lowExe == "chroma" && strings.Contains(lowCmd, "run")) {
		return aiRuntimeSpec{runtime: "chromadb", framework: "ChromaDB Vector DB", flag: "--version"}, true
	}
	return aiRuntimeSpec{}, false
}

func (c *ProcessCrawler) applyAIRuntimeSpec(pi *model.ProcessInfo, spec aiRuntimeSpec, cmdline string, args []string) bool {
	c.inspectSimpleService(pi, spec.runtime, spec.flag, args)
	pi.Framework = spec.framework
	if modelID := ExtractAIModelIdentifier(cmdline, args); modelID != "" {
		pi.Entrypoint = modelID
		if pi.RuntimeDetail != "" {
			pi.RuntimeDetail += " · model=" + modelID
		} else {
			pi.RuntimeDetail = spec.framework + " · model=" + modelID
		}
	}
	if detectGPUPresence() {
		pi.RuntimeDetail = strings.TrimSpace(pi.RuntimeDetail + " [GPU]")
	}
	return true
}

func (c *ProcessCrawler) classifyStandaloneMCPServer(pi *model.ProcessInfo, lowExe, lowName, exeBase, baseName, cmdline string, args []string) bool {
	if !IsMCPServerCommand(lowExe, lowName, cmdline, "") {
		return false
	}
	// Let Python runtimes fall through to inspectPython (preserves Python version & ServedDir)
	// and real Go binaries on disk fall through to inspectGoBinary (preserves Go buildinfo SBOM);
	// both annotate Framework = "MCP Server".
	if strings.HasPrefix(lowExe, "python") || strings.HasPrefix(lowName, "python") ||
		lowExe == "uvicorn" || lowExe == "gunicorn" {
		return false
	}
	if pi.Exe != "" && fileExists(pi.Exe) && c.readGoBuildInfo(pi.Exe) != nil {
		return false
	}
	c.inspectSimpleService(pi, "mcp-server", "--version", args)
	pi.Framework = "MCP Server"
	if pi.Entrypoint == "" {
		pi.Entrypoint = firstStr(exeBase, baseName)
	}
	return true
}

// IsMCPServerCommand passively checks process exe/name/cmdline/entrypoint for Model Context Protocol (MCP)
// server markers without ever reading /proc/<pid>/environ.
func IsMCPServerCommand(exeBase, baseName, cmdline, entrypoint string) bool {
	haystack := strings.ToLower(exeBase + " " + baseName + " " + cmdline + " " + entrypoint)
	for _, marker := range []string{
		"fastmcp",
		"@modelcontextprotocol/",
		"modelcontextprotocol",
		"mcp-server",
		"mcp_server",
		"--mcp-stdio",
		"--mcp-sse",
		"--mcp-http",
		"mcp-go",
	} {
		if strings.Contains(haystack, marker) {
			return true
		}
	}
	return false
}

// IsMCPProcess reports whether a discovered process is a live MCP server (either standalone runtime "mcp-server"
// or a Node.js/Python/Go workload running an MCP server framework/entrypoint).
func IsMCPProcess(p model.ProcessInfo) bool {
	if strings.EqualFold(strings.TrimSpace(p.Runtime), "mcp-server") {
		return true
	}
	if strings.Contains(strings.ToLower(p.Framework), "mcp") {
		return true
	}
	return IsMCPServerCommand(filepath.Base(p.Exe), p.Name, p.Cmdline, p.Entrypoint)
}

// IsAIOrMCPProcess reports whether a discovered process is an AI/LLM inference server, vector DB, or MCP server.
func IsAIOrMCPProcess(p model.ProcessInfo) bool {
	return isAIRuntime(p.Runtime) || IsMCPProcess(p)
}

// ExtractAIModelIdentifier passively extracts a served LLM/ML model name or weight filename from CLI args.
func ExtractAIModelIdentifier(cmdline string, args []string) string {
	if len(args) == 0 && strings.TrimSpace(cmdline) != "" {
		args = strings.Fields(cmdline)
	}
	longFlags := []string{
		"--model", "--model-id", "--model-path", "--model-repository",
		"--model_name", "--model_id", "--model_path", "--model_repository",
	}
	// Pass 1: explicit long flags always win over short `-m`, because `python3 -m <mod> --model org/model`
	// uses `-m` for the Python module!
	for i := 0; i < len(args); i++ {
		a := strings.Trim(args[i], `"'`)
		for _, fl := range longFlags {
			if a == fl && i+1 < len(args) {
				return strings.Trim(strings.TrimSpace(args[i+1]), `"'`)
			}
			if strings.HasPrefix(a, fl+"=") {
				return strings.Trim(strings.TrimSpace(strings.TrimPrefix(a, fl+"=")), `"'`)
			}
		}
	}
	// Pass 2: short `-m` flag when NOT invoked via python -m <module>
	isPython := len(args) > 0 && strings.HasPrefix(strings.ToLower(filepath.Base(args[0])), "python")
	if !isPython {
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-m" {
				return strings.Trim(strings.TrimSpace(args[i+1]), `"'`)
			}
		}
	}
	if m := reAIModelFlag.FindStringSubmatch(cmdline); len(m) == 2 {
		val := strings.TrimSpace(m[1])
		if !strings.HasPrefix(strings.ToLower(val), "vllm.") {
			return val
		}
	}
	if m := reGGUFFile.FindStringSubmatch(cmdline); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func detectGPUPresence() bool {
	if _, err := os.Stat("/dev/nvidia0"); err == nil {
		return true
	}
	if v := strings.TrimSpace(os.Getenv("CUDA_VISIBLE_DEVICES")); v != "" && v != "-1" && v != "none" {
		return true
	}
	return false
}

// ExtractMLBOMComponents emits CycloneDX 1.5 `machine-learning-model` components for live AI/LLM
// inference processes and served model weight artifacts (.gguf, .safetensors, .onnx, .pt, .pkl).
func ExtractMLBOMComponents(procs []model.ProcessInfo) []model.CycloneDXComponent {
	var comps []model.CycloneDXComponent
	seen := map[string]bool{}
	for _, p := range procs {
		if !isAIRuntime(p.Runtime) {
			continue
		}
		modelRef := strings.TrimSpace(p.Entrypoint)
		if modelRef == "" {
			modelRef = ExtractAIModelIdentifier(p.Cmdline, nil)
		}
		if modelRef == "" {
			continue
		}
		key := p.AppName + "|" + modelRef
		if seen[key] {
			continue
		}
		seen[key] = true

		purl := fmt.Sprintf("pkg:generic/ml-model/%s", url.PathEscape(filepath.Base(modelRef)))
		eco := "ml-model"
		lowRef := strings.ToLower(modelRef)
		isWeightFile := strings.HasSuffix(lowRef, ".gguf") || strings.HasSuffix(lowRef, ".safetensors") ||
			strings.HasSuffix(lowRef, ".onnx") || strings.HasSuffix(lowRef, ".pt") ||
			strings.HasSuffix(lowRef, ".pth") || strings.HasSuffix(lowRef, ".pkl")
		if strings.Count(modelRef, "/") == 1 && !strings.HasPrefix(modelRef, "/") && !isWeightFile {
			// HuggingFace repo style: org/model-name (e.g. meta-llama/Llama-3.1-8B-Instruct)
			org, repo, _ := strings.Cut(modelRef, "/")
			if org != "" && repo != "" {
				purl = fmt.Sprintf("pkg:huggingface/%s/%s", url.PathEscape(org), url.PathEscape(repo))
				eco = "huggingface"
			}
		}
		props := []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: eco},
			{Name: "karon:source_dir", Value: firstStr(p.ServedDir, p.Cwd)},
			{Name: "karon:scanner", Value: "karon-ml-bom"},
			{Name: "karon:loaded_in_memory", Value: "true"},
		}
		if p.AppName != "" {
			props = append(props, model.CycloneDXProperty{Name: "karon:app", Value: p.AppName})
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:       "machine-learning-model",
			Name:       modelRef,
			Version:    firstStr(p.RuntimeVersion, "live"),
			PURL:       purl,
			Properties: props,
		})
	}
	return comps
}

func isAIRuntime(rt string) bool {
	switch strings.ToLower(strings.TrimSpace(rt)) {
	case "ollama", "vllm", "triton", "tgi", "llama-cpp", "litellm", "qdrant", "milvus", "weaviate", "chromadb":
		return true
	default:
		return false
	}
}

// DetectUnsafePickleArtifacts checks whether an AI/ML workload references unsafe Python pickle
// weight files (.pkl, .pickle, .pt, .pth) instead of safe formats (.safetensors, .gguf).
func DetectUnsafePickleArtifacts(p model.ProcessInfo) []string {
	var hits []string
	seen := map[string]bool{}
	addHit := func(h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			hits = append(hits, h)
		}
	}
	check := func(s string) {
		for _, rawTok := range strings.Fields(s) {
			// Split flag=value forms so --model=/models/a.pt is inspected on its value portion
			if _, rhs, ok := strings.Cut(rawTok, "="); ok && rhs != "" {
				rawTok = rhs
			}
			tok := strings.ToLower(strings.Trim(rawTok, `"'(),;[]{}`))
			if tok == "" || strings.Contains(tok, "://") {
				continue
			}
			// Check longest extensions first so ".pth" never double-counts as ".pt".
			for _, ext := range []string{".pickle", ".pkl", ".pth", ".pt"} {
				if strings.HasSuffix(tok, ext) && len(tok) > len(ext) {
					addHit(ext)
					break
				}
			}
		}
	}
	check(p.Entrypoint)
	check(p.Cmdline)
	if p.ServedDir != "" && dirExists(p.ServedDir) && (isAIRuntime(p.Runtime) || p.Runtime == "python") {
		if entries, err := os.ReadDir(p.ServedDir); err == nil {
			for i, ent := range entries {
				if i >= 100 || ent.IsDir() {
					continue
				}
				low := strings.ToLower(ent.Name())
				if strings.HasSuffix(low, ".pkl") || strings.HasSuffix(low, ".pickle") || strings.HasSuffix(low, ".pt") || strings.HasSuffix(low, ".pth") {
					addHit(ent.Name())
					break
				}
			}
		}
	}
	return hits
}
