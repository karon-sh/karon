// Package karonmodel exposes Karon's core domain types for external Go modules
// (such as commercial control planes, custom collectors, and policy plugins)
// without forking github.com/karon-sh/karon.
package karonmodel

import "github.com/karon-sh/karon/internal/model"

type (
	Snapshot            = model.Snapshot
	AppMeta             = model.AppMeta
	HostInfo            = model.HostInfo
	ProcessInfo         = model.ProcessInfo
	OutboundConnection  = model.OutboundConnection
	ScannerInfo         = model.ScannerInfo
	TLSCertInfo         = model.TLSCertInfo
	SecurityFinding     = model.SecurityFinding
	CycloneDXBOM        = model.CycloneDXBOM
	CycloneDXMetadata   = model.CycloneDXMetadata
	CycloneDXTool       = model.CycloneDXTool
	CycloneDXComponent  = model.CycloneDXComponent
	CycloneDXProperty   = model.CycloneDXProperty
	VulnerabilityRecord = model.VulnerabilityRecord
)
