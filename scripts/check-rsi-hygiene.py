#!/usr/bin/env python3
"""Deterministic RSI Loop 4 code and prose hygiene check (zero external dependencies).

Checks:
1. Non-test Go files under internal/ and cmd/, and non-test TS/TSX files under web/src/,
   must stay at or below 800 LOC (with a ratcheted ceiling for pre-existing legacy files).
2. Zero em-dashes (U+2014) or en-dashes (U+2013) in docs/guides/ and web/src/pages/marketing/.
"""

from __future__ import annotations

import pathlib
import sys

DEFAULT_MAX_LOC = 800

# Ratcheted ceilings for pre-existing files already over 800 LOC on main.
# New files and all other files are strictly capped at DEFAULT_MAX_LOC (800).
LEGACY_LOC_ALLOWLIST: dict[str, int] = {
    "cmd/karon-server/main.go": 900,
    "internal/agent/languages.go": 1080,
    "internal/agent/proc_crawler.go": 1500,
    "internal/agent/sbom.go": 1080,
    "internal/server/ai_radar.go": 1120,
    "internal/server/campaigns.go": 1140,
    "internal/server/compliance.go": 1290,
    "internal/server/cve.go": 1120,
    "internal/server/db_apps.go": 930,
    "internal/server/eol.go": 1050,
    "internal/server/mcp.go": 1000,
    "internal/server/otel_ingest.go": 1330,
    "internal/server/policies_eval.go": 1000,
    "internal/server/pr_bot.go": 1490,
    "internal/server/rbac_scope.go": 1165,
    "internal/server/seed.go": 1090,
    "internal/server/vex_assistant.go": 1190,
    "web/src/data/docsGuides.ts": 1500,
    "web/src/lib/types.ts": 1650,
}

PROSE_DASH_DIRS = (
    "docs/guides",
    "web/src/pages/marketing",
)

FORBIDDEN_DASHES = (
    ("\u2014", "em-dash (U+2014)"),
    ("\u2013", "en-dash (U+2013)"),
)


def count_lines(path: pathlib.Path) -> int:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return sum(1 for _ in handle)


def check_loc(repo_root: pathlib.Path) -> tuple[list[str], list[str], int]:
    violations: list[str] = []
    shrink_notes: list[str] = []
    checked = 0

    candidates: list[pathlib.Path] = []
    for go_root in ("internal", "cmd"):
        base = repo_root / go_root
        if base.exists():
            for path in sorted(base.rglob("*.go")):
                if path.name.endswith("_test.go"):
                    continue
                candidates.append(path)

    web_src = repo_root / "web" / "src"
    if web_src.exists():
        for ext in ("*.ts", "*.tsx"):
            for path in sorted(web_src.rglob(ext)):
                name = path.name
                if name.endswith(".test.ts") or name.endswith(".test.tsx") or ".spec." in name:
                    continue
                candidates.append(path)

    for path in candidates:
        checked += 1
        rel = path.relative_to(repo_root).as_posix()
        loc = count_lines(path)
        limit = LEGACY_LOC_ALLOWLIST.get(rel, DEFAULT_MAX_LOC)
        if loc > limit:
            if rel in LEGACY_LOC_ALLOWLIST:
                violations.append(
                    f"LOC ratchet exceeded: {rel} has {loc} lines (legacy ceiling {limit}; refactor toward <= {DEFAULT_MAX_LOC})"
                )
            else:
                violations.append(
                    f"LOC budget exceeded: {rel} has {loc} lines (limit {DEFAULT_MAX_LOC})"
                )
        elif rel in LEGACY_LOC_ALLOWLIST and loc <= DEFAULT_MAX_LOC:
            shrink_notes.append(
                f"Allowlist cleanup candidate: {rel} is now {loc} lines (<= {DEFAULT_MAX_LOC})"
            )

    return violations, shrink_notes, checked


def check_dashes(repo_root: pathlib.Path) -> tuple[list[str], int]:
    violations: list[str] = []
    checked = 0

    for rel_dir in PROSE_DASH_DIRS:
        base = repo_root / rel_dir
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            checked += 1
            rel = path.relative_to(repo_root).as_posix()
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for lineno, line in enumerate(text.splitlines(), start=1):
                for char, label in FORBIDDEN_DASHES:
                    if char in line:
                        violations.append(
                            f"Forbidden {label} in {rel}:{lineno} (count={line.count(char)})"
                        )

    return violations, checked


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    loc_violations, shrink_notes, loc_checked = check_loc(repo_root)
    dash_violations, dash_checked = check_dashes(repo_root)

    print(
        f"RSI Loop 4 Hygiene Check: scanned {loc_checked} source files (budget <= {DEFAULT_MAX_LOC} LOC) "
        f"and {dash_checked} prose/marketing files."
    )

    for note in shrink_notes:
        print(f"INFO: {note}")

    all_violations = loc_violations + dash_violations
    if all_violations:
        print(f"FAILED: found {len(all_violations)} hygiene violation(s):")
        for item in all_violations:
            print(f"  - {item}")
        return 1

    print("PASSED: 0 LOC budget violations and 0 forbidden em-dash/en-dash characters.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
