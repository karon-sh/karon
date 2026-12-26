package agent

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

// readNpmPackageLicense inspects a package.json for its SPDX license field (string or {type}).
func readNpmPackageLicense(pkgJSONPath string) string {
	data, err := readFileCapped(pkgJSONPath, 1<<20)
	if err != nil {
		return ""
	}
	var pkg struct {
		License json.RawMessage `json:"license"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil || len(pkg.License) == 0 {
		return ""
	}
	var strLic string
	if json.Unmarshal(pkg.License, &strLic) == nil && strings.TrimSpace(strLic) != "" {
		return normalizeLicenseString(strLic)
	}
	var objLic struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(pkg.License, &objLic) == nil && strings.TrimSpace(objLic.Type) != "" {
		return normalizeLicenseString(objLic.Type)
	}
	return ""
}

// enrichNpmNodeModulesLicenses fills missing SPDX licenses for npm components by reading
// node_modules/<name>/package.json when present (capped for bounded disk I/O).
func enrichNpmNodeModulesLicenses(accessDir string, comps []model.CycloneDXComponent) []model.CycloneDXComponent {
	nmDir := filepath.Join(accessDir, "node_modules")
	if !dirExists(nmDir) {
		return comps
	}
	checked := 0
	for i := range comps {
		if checked >= 120 {
			break
		}
		if comps[i].PrimaryLicense() != "" || comps[i].GetProperty("karon:ecosystem") != "npm" {
			continue
		}
		if strings.Contains(comps[i].Name, "..") || strings.HasPrefix(comps[i].Name, "/") || strings.Contains(comps[i].Name, `\`) {
			continue
		}
		pkgPath := filepath.Join(nmDir, comps[i].Name, "package.json")
		if rel, err := filepath.Rel(nmDir, pkgPath); err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		if fileExists(pkgPath) {
			checked++
			if lic := readNpmPackageLicense(pkgPath); lic != "" {
				comps[i].Licenses = model.MakeLicenseChoices(lic)
			}
		}
	}
	return comps
}

func normalizeLicenseString(raw string) string {
	s := stripEnclosingParens(strings.TrimSpace(raw))
	if s == "" || strings.EqualFold(s, "UNLICENSED") || strings.EqualFold(s, "SEE LICENSE IN LICENSE") {
		return ""
	}
	return truncate(s, 96)
}

func stripEnclosingParens(s string) string {
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		depth := 0
		enclosesAll := true
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 && i < len(s)-1 {
					enclosesAll = false
				}
			}
			if !enclosesAll {
				break
			}
		}
		if !enclosesAll || depth != 0 {
			break
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}
