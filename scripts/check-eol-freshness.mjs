#!/usr/bin/env node
/**
 * Deterministic RSI Loop 3 Runtime EOL Freshness Checker (zero npm dependencies).
 *
 * Parses internal/server/eol.go (var eolCatalog = map[string]eolProduct{...}),
 * queries https://endoflife.date/api/<slug>.json for core runtimes/OSes, and reports:
 *   1. Existing cycle EOL date drift > driftDays (default: 14 days).
 *   2. Missing newer active or LTS cycles not yet in internal/server/eol.go.
 *
 * Transient upstream HTTP/network errors fail soft (never reported as drift).
 *
 * Flags:
 *   --eol-file <path>       Path to eol.go (default: internal/server/eol.go)
 *   --drift-days <N>        Minimum day delta to flag EOL date drift (default: 14)
 *   --markdown-out <path>   Write Markdown drift report to path when drift is found
 *   --json                  Print JSON report to stdout instead of Markdown
 *   --fail-on-drift         Exit 2 when drift is detected (exit 0 when clean or upstream unavailable)
 */

import fs from "node:fs";
import path from "node:path";
import process from "node:process";

const CORE_PRODUCTS = [
  { key: "go", slug: "go", ltsOnly: false, evenMinorOnly: false },
  { key: "nodejs", slug: "nodejs", ltsOnly: true, evenMinorOnly: false },
  { key: "python", slug: "python", ltsOnly: false, evenMinorOnly: false },
  { key: "kubernetes", slug: "kubernetes", ltsOnly: false, evenMinorOnly: false },
  { key: "postgres", slug: "postgresql", ltsOnly: false, evenMinorOnly: false },
  { key: "redis", slug: "redis", ltsOnly: false, evenMinorOnly: false },
  { key: "nginx", slug: "nginx", ltsOnly: false, evenMinorOnly: true },
  { key: "dotnet", slug: "dotnet", ltsOnly: false, evenMinorOnly: false },
  { key: "ubuntu", slug: "ubuntu", ltsOnly: true, evenMinorOnly: false },
  { key: "rhel", slug: "rhel", ltsOnly: false, evenMinorOnly: false },
];

function parseArgs(argv) {
  const opts = {
    eolFile: "internal/server/eol.go",
    driftDays: 14,
    markdownOut: "",
    json: false,
    failOnDrift: false,
    apiBase: "https://endoflife.date/api",
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--eol-file" && argv[i + 1]) {
      opts.eolFile = argv[++i];
    } else if (arg === "--drift-days" && argv[i + 1]) {
      const parsed = Number.parseInt(argv[++i], 10);
      if (Number.isFinite(parsed) && parsed >= 0) opts.driftDays = parsed;
    } else if (arg === "--markdown-out" && argv[i + 1]) {
      opts.markdownOut = argv[++i];
    } else if (arg === "--api-base" && argv[i + 1]) {
      opts.apiBase = argv[++i].replace(/\/+$/, "");
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--fail-on-drift") {
      opts.failOnDrift = true;
    }
  }
  return opts;
}

/**
 * Parse var eolCatalog = map[string]eolProduct{ ... } from internal/server/eol.go.
 */
function parseEolCatalog(source) {
  const startMatch = source.match(/var\s+eolCatalog\s*=\s*map\[string\]eolProduct\s*\{/);
  if (!startMatch || startMatch.index === undefined) {
    throw new Error("Could not locate eolCatalog map in eol.go");
  }
  const startIdx = startMatch.index + startMatch[0].length;
  // Walk braces to find the matching closing brace of eolCatalog
  let depth = 1;
  let endIdx = startIdx;
  let inString = false;
  let escaped = false;
  for (let i = startIdx; i < source.length && depth > 0; i++) {
    const ch = source[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
    } else if (ch === "{") {
      depth++;
    } else if (ch === "}") {
      depth--;
      if (depth === 0) {
        endIdx = i;
        break;
      }
    }
  }

  const catalogBody = source.slice(startIdx, endIdx);
  const catalog = {};

  // Match each `"key": { ... }` product entry
  const productRe = /"([^"]+)":\s*\{([\s\S]*?)\n\t\},/g;
  let prodMatch;
  while ((prodMatch = productRe.exec(catalogBody)) !== null) {
    const key = prodMatch[1];
    const block = prodMatch[2];
    const latestMatch = block.match(/latest:\s*"([^"]+)"/);
    const latest = latestMatch ? latestMatch[1] : "";
    const cycles = new Map();

    const cycleRe = /\{\s*cycle:\s*"([^"]+)"\s*,\s*eolDate:\s*"(\d{4}-\d{2}-\d{2})"\s*\}/g;
    let cycMatch;
    while ((cycMatch = cycleRe.exec(block)) !== null) {
      cycles.set(cycMatch[1], cycMatch[2]);
    }

    catalog[key] = { latest, cycles };
  }

  return catalog;
}

function parseVersionTuple(cycle) {
  const m = String(cycle).trim().match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?$/);
  if (!m) return null;
  return [
    Number.parseInt(m[1], 10),
    m[2] !== undefined ? Number.parseInt(m[2], 10) : 0,
    m[3] !== undefined ? Number.parseInt(m[3], 10) : 0,
  ];
}

function compareTuples(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

function isISODate(val) {
  return typeof val === "string" && /^\d{4}-\d{2}-\d{2}$/.test(val);
}

function daysBetween(isoA, isoB) {
  const msA = Date.parse(`${isoA}T00:00:00Z`);
  const msB = Date.parse(`${isoB}T00:00:00Z`);
  if (!Number.isFinite(msA) || !Number.isFinite(msB)) return 0;
  return Math.round(Math.abs(msA - msB) / 86400000);
}

function isActiveUpstreamCycle(row, todayIso) {
  if (row.eol === false) return true;
  if (row.eol === true) return false;
  if (isISODate(row.eol)) {
    return row.eol >= todayIso;
  }
  return false;
}

function isLtsCycle(row) {
  return row.lts === true || (typeof row.lts === "string" && row.lts.length > 0);
}

async function fetchProductJson(apiBase, slug) {
  const url = `${apiBase}/${slug}.json`;
  let lastErr = null;
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const res = await fetch(url, {
        headers: {
          Accept: "application/json",
          "User-Agent": "karon-rsi-eol-freshness/1.0",
        },
        signal: AbortSignal.timeout(10000),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      if (!Array.isArray(data)) {
        throw new Error("Expected JSON array from endoflife.date");
      }
      return { ok: true, data, url };
    } catch (err) {
      lastErr = err;
    }
  }
  return { ok: false, error: String(lastErr?.message || lastErr), url };
}

function formatMarkdown(report) {
  const lines = [];
  lines.push(`# Runtime EOL Intelligence Freshness Report (${report.checkedAt})`);
  lines.push("");
  lines.push(`- **Catalog:** \`${report.eolFile}\``);
  lines.push(`- **Products Checked:** ${report.checkedProducts}/${report.totalProducts} (${report.fetchErrors.length} upstream fetch error(s))`);
  lines.push(`- **Date Drift Threshold:** > ${report.driftDays} days`);
  lines.push(`- **Total Drift Findings:** ${report.totalDrifts} (${report.dateDrifts.length} EOL date drift(s), ${report.missingCycles.length} missing newer active/LTS cycle(s))`);
  lines.push("");

  if (report.missingCycles.length > 0) {
    lines.push("## Missing Newer Active / LTS Cycles");
    lines.push("");
    lines.push("| Karon Key | Upstream Slug | Missing Cycle | Upstream EOL | LTS | Release Date | Current Highest in eol.go |");
    lines.push("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |");
    for (const item of report.missingCycles) {
      const eolText = item.upstreamEol === false ? "active (no fixed date)" : String(item.upstreamEol);
      const ltsText = item.lts ? (typeof item.lts === "string" ? item.lts : "yes") : "no";
      lines.push(
        `| \`${item.key}\` | \`${item.slug}\` | \`${item.cycle}\` | \`${eolText}\` | ${ltsText} | \`${item.releaseDate || "n/a"}\` | \`${item.highestLocalCycle}\` |`
      );
    }
    lines.push("");
  }

  if (report.dateDrifts.length > 0) {
    lines.push(`## EOL Date Drift (> ${report.driftDays} Days)`);
    lines.push("");
    lines.push("| Karon Key | Cycle | eol.go Date | Upstream Date | Delta (Days) |");
    lines.push("| :--- | :--- | :--- | :--- | ---: |");
    for (const item of report.dateDrifts) {
      lines.push(
        `| \`${item.key}\` | \`${item.cycle}\` | \`${item.localEol}\` | \`${item.upstreamEol}\` | ${item.diffDays} |`
      );
    }
    lines.push("");
  }

  if (report.fetchErrors.length > 0) {
    lines.push("## Soft-Failed Upstream Fetches (Ignored)");
    lines.push("");
    for (const err of report.fetchErrors) {
      lines.push(`- \`${err.key}\` (\`${err.slug}\`): ${err.error}`);
    }
    lines.push("");
  }

  if (report.totalDrifts === 0) {
    lines.push("No meaningful EOL date drift or missing active/LTS cycles detected.");
    lines.push("");
  } else {
    lines.push("## Suggested Action");
    lines.push("");
    lines.push("Update `eolCatalog` in `internal/server/eol.go` to align cycle dates and add new active/LTS cycles, then run:");
    lines.push("");
    lines.push("```bash");
    lines.push("go test -v -race ./internal/server/...");
    lines.push("node scripts/check-eol-freshness.mjs");
    lines.push("```");
    lines.push("");
  }

  return lines.join("\n");
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const eolPath = path.resolve(opts.eolFile);
  const source = fs.readFileSync(eolPath, "utf8");
  const catalog = parseEolCatalog(source);

  const now = new Date();
  const todayIso = now.toISOString().slice(0, 10);
  const checkedAt = now.toISOString().replace("T", " ").slice(0, 16) + " UTC";

  const dateDrifts = [];
  const missingCycles = [];
  const fetchErrors = [];
  let checkedProducts = 0;

  for (const prod of CORE_PRODUCTS) {
    const local = catalog[prod.key];
    if (!local) {
      fetchErrors.push({
        key: prod.key,
        slug: prod.slug,
        error: `Key "${prod.key}" not found in ${opts.eolFile}`,
      });
      continue;
    }

    const fetched = await fetchProductJson(opts.apiBase, prod.slug);
    if (!fetched.ok) {
      fetchErrors.push({
        key: prod.key,
        slug: prod.slug,
        error: fetched.error,
      });
      continue;
    }
    checkedProducts++;

    // Determine highest numeric cycle currently recorded in eol.go
    let highestLocalCycle = "";
    let highestLocalTuple = null;
    for (const cyc of local.cycles.keys()) {
      const tuple = parseVersionTuple(cyc);
      if (!tuple) continue;
      if (!highestLocalTuple || compareTuples(tuple, highestLocalTuple) > 0) {
        highestLocalTuple = tuple;
        highestLocalCycle = cyc;
      }
    }

    for (const row of fetched.data) {
      const cyc = String(row.cycle ?? "").trim();
      if (!cyc) continue;

      if (local.cycles.has(cyc)) {
        const localEol = local.cycles.get(cyc);
        if (isISODate(row.eol)) {
          const diffDays = daysBetween(localEol, row.eol);
          if (diffDays > opts.driftDays) {
            dateDrifts.push({
              key: prod.key,
              slug: prod.slug,
              cycle: cyc,
              localEol,
              upstreamEol: row.eol,
              diffDays,
            });
          }
        }
        continue;
      }

      // Check for missing newer active/LTS cycles
      const tuple = parseVersionTuple(cyc);
      if (!tuple || !highestLocalTuple) continue;
      if (compareTuples(tuple, highestLocalTuple) <= 0) continue;
      if (!isActiveUpstreamCycle(row, todayIso)) continue;
      if (prod.ltsOnly && !isLtsCycle(row)) continue;
      if (prod.evenMinorOnly && tuple[1] % 2 !== 0) continue;

      missingCycles.push({
        key: prod.key,
        slug: prod.slug,
        cycle: cyc,
        upstreamEol: row.eol,
        lts: isLtsCycle(row) ? row.lts : false,
        releaseDate: row.releaseDate || "",
        highestLocalCycle,
      });
    }
  }

  const report = {
    checkedAt,
    eolFile: opts.eolFile,
    driftDays: opts.driftDays,
    totalProducts: CORE_PRODUCTS.length,
    checkedProducts,
    totalDrifts: dateDrifts.length + missingCycles.length,
    dateDrifts,
    missingCycles,
    fetchErrors,
  };

  const markdown = formatMarkdown(report);

  if (opts.markdownOut) {
    if (report.totalDrifts > 0) {
      fs.writeFileSync(opts.markdownOut, markdown, "utf8");
    } else if (fs.existsSync(opts.markdownOut)) {
      fs.unlinkSync(opts.markdownOut);
    }
  }

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(markdown);
  }

  if (opts.failOnDrift && report.totalDrifts > 0) {
    process.exit(2);
  }
  process.exit(0);
}

main().catch((err) => {
  process.stderr.write(`Fatal error in check-eol-freshness.mjs: ${err?.stack || err}\n`);
  process.exit(1);
});
