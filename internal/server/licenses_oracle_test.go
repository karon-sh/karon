package server

import (
	"strings"
	"testing"

	"pgregory.net/rapid"
)

/*
Oracle: SPDX License Expression Risk Classifier

Owns:
  - ClassifyLicenseRisk, classifySingleLicense (internal/server/licenses.go)

Laws:
  L1 (SPDX boolean algebra & parenthesized precedence — licenses.go:42-106):
     For every well-formed SPDX expression built from leaves, parenthesized groups,
     AND (higher precedence), and OR (lower precedence):
       - OR takes the most permissive branch (min risk under low < medium < unknown < high).
       - AND takes the strictest branch (max risk under low < unknown < medium < high).
       - Parentheses override operator precedence: "(MIT OR Apache-2.0) AND GPL-3.0" MUST
         evaluate to "high", never "low".
       - Commutativity: Risk(A OR B) == Risk(B OR A) and Risk(A AND B) == Risk(B AND A).
       - Idempotency: Risk(A OR A) == Risk(A) and Risk(A AND A) == Risk(A).
       - Whitespace & parenthesis padding around leaves or operators never changes Risk.

  L2 (Leaf risk tiers & Classpath exception — licenses.go:108-143):
     AGPL, SSPL, BUSL/BSL-1, Elastic-2, CPAL, OSL-3, and plain GPL classify as "high";
     LGPL, MPL, EPL, CDDL, EUPL, CC-BY-SA classify as "medium";
     MIT, Apache, BSD, ISC, 0BSD, Unlicense, Zlib, PSF, Artistic, CC0, WTFPL, BlueOak-1.0.0,
     and GPL WITH Classpath / Classpath-exception classify as "low";
     empty or unrecognized identifiers classify as "unknown".
*/

type spdxNode struct {
	op    string // "", "AND", "OR"
	leaf  string
	left  *spdxNode
	right *spdxNode
}

func (n *spdxNode) render(t *rapid.T) string {
	if n.op == "" {
		pad := rapid.SampledFrom([]string{"", " ", "  "}).Draw(t, "leafPad")
		if rapid.Bool().Draw(t, "wrapLeaf") {
			return "(" + pad + n.leaf + pad + ")"
		}
		return n.leaf
	}
	l := n.left.render(t)
	r := n.right.render(t)
	// Wrap child with parens when needed to preserve AST precedence
	if n.op == "AND" && n.left.op == "OR" {
		l = "(" + l + ")"
	}
	if n.op == "AND" && n.right.op == "OR" {
		r = "(" + r + ")"
	}
	sp := rapid.SampledFrom([]string{" ", "  "}).Draw(t, "opSp")
	op := n.op
	if rapid.Bool().Draw(t, "lowerOp") {
		op = strings.ToLower(op)
	}
	expr := l + sp + op + sp + r
	if rapid.Bool().Draw(t, "wrapExpr") {
		return "( " + expr + " )"
	}
	return expr
}

func modelLeafRisk(leaf string) string {
	u := strings.ToUpper(strings.TrimSpace(leaf))
	switch {
	case strings.Contains(u, "AGPL"), strings.Contains(u, "SSPL"),
		strings.Contains(u, "BUSL"), strings.Contains(u, "BSL-1"),
		strings.Contains(u, "ELASTIC-2"), strings.Contains(u, "CPAL"), strings.Contains(u, "OSL-3"):
		return "high"
	case strings.Contains(u, "GPL") && !strings.Contains(u, "LGPL") && !strings.Contains(u, "CLASSPATH"):
		return "high"
	case strings.Contains(u, "LGPL"), strings.Contains(u, "MPL-"), strings.Contains(u, "EPL-"),
		strings.Contains(u, "CDDL"), strings.Contains(u, "EUPL"), strings.Contains(u, "CC-BY-SA"):
		return "medium"
	case u == "MIT", strings.HasPrefix(u, "MIT-"), strings.HasPrefix(u, "APACHE"),
		strings.HasPrefix(u, "BSD"), u == "ISC", u == "0BSD", u == "UNLICENSE", u == "ZLIB",
		strings.HasPrefix(u, "PSF"), strings.HasPrefix(u, "ARTISTIC"), strings.HasPrefix(u, "CC0"),
		u == "WTFPL", u == "BLUEOAK-1.0.0", strings.Contains(u, "CLASSPATH"):
		return "low"
	default:
		return "unknown"
	}
}

func modelEvalSPDX(n *spdxNode) string {
	if n.op == "" {
		return modelLeafRisk(n.leaf)
	}
	lr := modelEvalSPDX(n.left)
	rr := modelEvalSPDX(n.right)
	if n.op == "OR" {
		rank := map[string]int{"low": 1, "medium": 2, "unknown": 3, "high": 4}
		if rank[lr] <= rank[rr] {
			return lr
		}
		return rr
	}
	// AND
	rank := map[string]int{"low": 1, "unknown": 2, "medium": 3, "high": 4}
	if rank[lr] >= rank[rr] {
		return lr
	}
	return rr
}

func genSPDXNode(t *rapid.T, depth int) *spdxNode {
	leaves := []string{
		"MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "GPL-2.0+ WITH Classpath",
		"GPL-2.0-only WITH Classpath-exception-2.0",
		"LGPL-2.1-only", "MPL-2.0", "EPL-2.0",
		"GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0", "BUSL-1.1",
		"Proprietary-Custom-1.0",
	}
	if depth <= 0 || rapid.Bool().Draw(t, "isLeaf") {
		return &spdxNode{leaf: rapid.SampledFrom(leaves).Draw(t, "leaf")}
	}
	op := rapid.SampledFrom([]string{"AND", "OR"}).Draw(t, "op")
	return &spdxNode{
		op:    op,
		left:  genSPDXNode(t, depth-1),
		right: genSPDXNode(t, depth-1),
	}
}

func TestOracleLicenses_SPDXExpressions(t *testing.T) {
	t.Parallel()
	// Constructed regression cases for critical legal precedence bugs
	for _, tc := range []struct {
		expr, want string
	}{
		{"", "unknown"},
		{"   ", "unknown"},
		{"( MIT )", "low"},
		{"(MIT OR Apache-2.0) AND GPL-3.0", "high"},
		{"GPL-3.0 AND (MIT OR Apache-2.0)", "high"},
		{"(MIT AND GPL-3.0) OR Apache-2.0", "low"},
		{"(MIT AND GPL-3.0) OR LGPL-2.1", "medium"},
		{"GPL-2.0+ WITH Classpath", "low"},
		{"MIT  OR  GPL-3.0", "low"},
	} {
		got := ClassifyLicenseRisk(tc.expr)
		if got.Risk != tc.want {
			t.Fatalf("L1/L2 regression failed for %q: got=%q want=%q (%+v)", tc.expr, got.Risk, tc.want, got)
		}
	}

	rapid.Check(t, func(t *rapid.T) {
		ast := genSPDXNode(t, 3)
		expr := ast.render(t)
		got := ClassifyLicenseRisk(expr)
		want := modelEvalSPDX(ast)

		if got.Risk != want {
			t.Fatalf("L1 violated for expr=%q: got risk=%q want=%q (reason=%q)", expr, got.Risk, want, got.Reason)
		}
		if got.License != strings.TrimSpace(expr) {
			t.Fatalf("L1 License field not preserved: expr=%q got=%q", expr, got.License)
		}

		// Commutativity on two independent expressions
		a := genSPDXNode(t, 1).render(t)
		b := genSPDXNode(t, 1).render(t)
		if ClassifyLicenseRisk("("+a+") OR ("+b+")").Risk != ClassifyLicenseRisk("("+b+") OR ("+a+")").Risk {
			t.Fatalf("L1 OR commutativity violated for %q and %q", a, b)
		}
		if ClassifyLicenseRisk("("+a+") AND ("+b+")").Risk != ClassifyLicenseRisk("("+b+") AND ("+a+")").Risk {
			t.Fatalf("L1 AND commutativity violated for %q and %q", a, b)
		}
	})
}
