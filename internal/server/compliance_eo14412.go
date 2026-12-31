package server

import (
	"fmt"
	"sort"
)

func (d *complianceEvalData) effectiveEO14412Summary() EO14412Summary {
	if d.extra != nil && d.extra.cbom != nil && d.extra.cbom.EO14412Summary != nil {
		return *d.extra.cbom.EO14412Summary
	}
	sum := newEO14412Summary()
	for _, c := range d.certs {
		tier, cat, _ := classifyEO14412Cert(c)
		sum.recordAsset(tier, cat, c.InternetExposed)
	}
	return *sum
}

func appendUniqueSorted(dst []string, val string) []string {
	if val == "" || containsStr(dst, val) {
		return dst
	}
	dst = append(dst, val)
	sort.Strings(dst)
	return dst
}

func (d *complianceEvalData) collectEO14412DSAAffected() []string {
	var affected []string
	if d.extra == nil || d.extra.cbom == nil {
		for _, c := range d.certs {
			if _, cat, _ := classifyEO14412Cert(c); cat == eo14412CatDSA {
				affected = appendUniqueSorted(affected, firstNonEmpty(c.AppName, c.SubjectCN))
			}
		}
		return affected
	}
	for _, c := range d.extra.cbom.Certificates {
		if c.EO14412Category == eo14412CatDSA {
			affected = appendUniqueSorted(affected, firstNonEmpty(c.AppName, c.SubjectCN))
		}
	}
	for _, pf := range d.extra.cbom.ProtocolFindings {
		if pf.EO14412Category == eo14412CatDSA {
			affected = appendUniqueSorted(affected, pf.AppName)
		}
	}
	return affected
}

func (d *complianceEvalData) evalEO14412DSAZero(id, art, title string) ComplianceControl {
	sum := d.effectiveEO14412Summary()
	status := "PASS"
	if sum.DSACount > 0 {
		status = "FAIL"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d DSA assets (TLS certs + SSH host/accepted keys)", sum.DSACount),
		"EO 14412 USG Tier 1 requires immediate mitigation and removal of deprecated DSA certificates and OpenSSH ssh-dss keys.",
		d.collectEO14412DSAAffected())
}

func (d *complianceEvalData) evalEO14412DHZero(id, art, title string) ComplianceControl {
	sum := d.effectiveEO14412Summary()
	var affected []string
	if d.extra != nil && d.extra.cbom != nil {
		for _, pf := range d.extra.cbom.ProtocolFindings {
			if pf.EO14412Category == eo14412CatDeprecatedDH {
				affected = appendUniqueSorted(affected, pf.AppName)
			}
		}
	}
	status := "PASS"
	if sum.DeprecatedDHCount > 0 {
		status = "FAIL"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d deprecated DH findings (IKE 22/23/24, MODP <2048, SSH/TLS DH)", sum.DeprecatedDHCount),
		"EO 14412 USG Tier 1 requires immediate removal of deprecated IKE DH groups 22/23/24, MODP <2048, weak SSH DH KEX, and weak TLS DH params.",
		affected)
}

func (d *complianceEvalData) evalEO14412ECPairingZero(id, art, title string) ComplianceControl {
	sum := d.effectiveEO14412Summary()
	var affected []string
	if d.extra != nil && d.extra.cbom != nil {
		for _, lib := range d.extra.cbom.CryptoLibraries {
			if lib.EO14412Category == eo14412CatECPairing {
				affected = appendUniqueSorted(affected, fmt.Sprintf("%s (%s)", lib.AppName, lib.Name))
			}
		}
	}
	status := "PASS"
	if sum.ECPairingCount > 0 {
		status = "FAIL"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d pairing-based cryptography library instances", sum.ECPairingCount),
		"EO 14412 USG Tier 1 requires immediate mitigation of elliptic curve pairing-based cryptography libraries (blst, py_ecc, gnark-crypto, ark-*, bn256).",
		affected)
}

func (d *complianceEvalData) collectEO14412Tier2Affected() ([]string, bool) {
	var affected []string
	exposed := false
	if d.extra == nil || d.extra.cbom == nil {
		for _, c := range d.certs {
			if tier, _, _ := classifyEO14412Cert(c); tier == eo14412Tier2Accelerated {
				affected = appendUniqueSorted(affected, firstNonEmpty(c.AppName, c.SubjectCN))
				exposed = exposed || c.InternetExposed
			}
		}
		return affected, exposed
	}
	for _, c := range d.extra.cbom.Certificates {
		if c.EO14412Tier == eo14412Tier2Accelerated {
			affected = appendUniqueSorted(affected, firstNonEmpty(c.AppName, c.SubjectCN))
			exposed = exposed || c.InternetExposed
		}
	}
	for _, lib := range d.extra.cbom.CryptoLibraries {
		if lib.EO14412Tier == eo14412Tier2Accelerated {
			affected = appendUniqueSorted(affected, lib.AppName)
			exposed = exposed || lib.InternetExposed
		}
	}
	for _, pf := range d.extra.cbom.ProtocolFindings {
		if pf.EO14412Tier == eo14412Tier2Accelerated {
			affected = appendUniqueSorted(affected, pf.AppName)
			exposed = exposed || pf.InternetExposed
		}
	}
	return affected, exposed
}

func (d *complianceEvalData) evalEO14412AcceleratedECC(id, art, title string) ComplianceControl {
	sum := d.effectiveEO14412Summary()
	affected, internetExposedTier2 := d.collectEO14412Tier2Affected()
	status := "PASS"
	if internetExposedTier2 {
		status = "FAIL"
	} else if sum.AcceleratedECCCount > 0 {
		status = "WARN"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d Tier 2 accelerated ECC assets (P-256 / Ed25519 / X25519)", sum.AcceleratedECCCount),
		"EO 14412 USG Tier 2 calls for accelerated migration off non-P-384/P-521 curves (ECDH/ECDSA P-256, Ed25519, X25519) onto hybrid PQC or interim P-384/P-521.",
		affected)
}

func collectEO14412UrgentExposed(cbom *CBOMReport) []string {
	if cbom == nil {
		return nil
	}
	isUrgent := func(tier string) bool {
		return tier == eo14412Tier1Immediate || tier == eo14412Tier2Accelerated
	}
	var affected []string
	for _, c := range cbom.Certificates {
		if c.InternetExposed && isUrgent(c.EO14412Tier) {
			affected = appendUniqueSorted(affected, firstNonEmpty(c.AppName, c.SubjectCN))
		}
	}
	for _, lib := range cbom.CryptoLibraries {
		if lib.InternetExposed && isUrgent(lib.EO14412Tier) {
			affected = appendUniqueSorted(affected, lib.AppName)
		}
	}
	for _, pf := range cbom.ProtocolFindings {
		if pf.InternetExposed && isUrgent(pf.EO14412Tier) {
			affected = appendUniqueSorted(affected, pf.AppName)
		}
	}
	return affected
}

func (d *complianceEvalData) evalEO14412PQCTransition(id, art, title string) ComplianceControl {
	sum := d.effectiveEO14412Summary()
	total := sum.Tier1Immediate + sum.Tier2Accelerated + sum.InterimBridge + sum.PQCReady
	var affected []string
	if d.extra != nil {
		affected = collectEO14412UrgentExposed(d.extra.cbom)
	}
	status := "PASS"
	switch {
	case sum.InternetExposedUrgent > 0:
		status = "FAIL"
	case sum.PQCReady > 0 || total == 0:
		status = "PASS"
	default:
		status = "WARN"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d internet-exposed urgent · %d interim bridge · %d PQC-ready", sum.InternetExposedUrgent, sum.InterimBridge, sum.PQCReady),
		"NIST exposure-based prioritization requires remediating internet-facing Tier 1 and Tier 2 assets first while adopting NIST PQC (ML-KEM / ML-DSA) or interim P-384/P-521 bridges.",
		affected)
}
