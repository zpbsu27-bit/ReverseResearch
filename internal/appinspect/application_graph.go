package appinspect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

const (
	MaxApplicationGraphPage    = 16
	MaxApplicationGraphRecords = 120000
)

type ApplicationGraphRecord struct {
	ID                    string                        `json:"id"`
	Type                  string                        `json:"type"`
	Kind                  string                        `json:"kind"`
	NodeID                string                        `json:"node_id,omitempty"`
	FromNodeID            string                        `json:"from_node_id,omitempty"`
	ToNodeID              string                        `json:"to_node_id,omitempty"`
	CandidateNodeIDs      []string                      `json:"candidate_node_ids,omitempty"`
	SourcePath            string                        `json:"source_path,omitempty"`
	SourcePathTruncated   bool                          `json:"source_path_truncated,omitempty"`
	SourceSHA256          string                        `json:"source_sha256,omitempty"`
	TargetPath            string                        `json:"target_path,omitempty"`
	TargetPathTruncated   bool                          `json:"target_path_truncated,omitempty"`
	Specifier             string                        `json:"specifier,omitempty"`
	SpecifierTruncated    bool                          `json:"specifier_truncated,omitempty"`
	Resolution            string                        `json:"resolution,omitempty"`
	Loader                string                        `json:"loader,omitempty"`
	Reason                string                        `json:"reason,omitempty"`
	ASTNode               int                           `json:"ast_node,omitempty"`
	Dynamic               bool                          `json:"dynamic,omitempty"`
	Authority             string                        `json:"authority,omitempty"`
	EpistemicState        string                        `json:"epistemic_state,omitempty"`
	LocalName             string                        `json:"local_name,omitempty"`
	ExportName            string                        `json:"export_name,omitempty"`
	ValueKind             string                        `json:"value_kind,omitempty"`
	Framework             string                        `json:"framework,omitempty"`
	Runtime               string                        `json:"runtime,omitempty"`
	Registration          int                           `json:"registration,omitempty"`
	ModuleIndex           *int                          `json:"module_index,omitempty"`
	ModuleKey             string                        `json:"module_key,omitempty"`
	KeyState              string                        `json:"key_state,omitempty"`
	CandidateCount        int                           `json:"candidate_count,omitempty"`
	CandidatePaths        []string                      `json:"candidate_paths,omitempty"`
	VirtualCandidateCount int                           `json:"virtual_candidate_count,omitempty"`
	VirtualCandidates     []ApplicationVirtualModule    `json:"virtual_candidates,omitempty"`
	PackageCount          int                           `json:"package_count,omitempty"`
	Packages              []ApplicationPackageReference `json:"packages,omitempty"`
}

type ApplicationGraphReport struct {
	Path                           string                   `json:"path"`
	SHA256                         string                   `json:"sha256"`
	IdentityKind                   string                   `json:"identity_kind"`
	GraphSHA256                    string                   `json:"graph_sha256"`
	TotalModules                   int                      `json:"total_modules"`
	TotalVirtualModules            int                      `json:"total_virtual_modules"`
	TotalRelations                 int                      `json:"total_relations"`
	TotalImports                   int                      `json:"total_imports"`
	TotalExports                   int                      `json:"total_exports"`
	TotalModuleRequests            int                      `json:"total_module_requests"`
	TotalEntryCandidates           int                      `json:"total_entry_candidates"`
	TotalChunkCandidates           int                      `json:"total_chunk_candidates"`
	TotalChunkRegistrations        int                      `json:"total_chunk_registrations"`
	TotalChunkFilenameTemplates    int                      `json:"total_chunk_filename_templates"`
	TotalChunkFilenameMappings     int                      `json:"total_chunk_filename_mappings"`
	AmbiguousChunkFilenameMappings int                      `json:"ambiguous_chunk_filename_mappings"`
	TotalRegistrations             int                      `json:"total_registrations"`
	TotalFactoryCandidates         int                      `json:"total_factory_candidates"`
	TotalBundleFacts               int                      `json:"total_bundle_facts"`
	TotalDynamicRelations          int                      `json:"total_dynamic_relations"`
	ResolvedBundleRequests         int                      `json:"resolved_bundle_requests"`
	AmbiguousBundleRequests        int                      `json:"ambiguous_bundle_requests"`
	UnresolvedBundleRequests       int                      `json:"unresolved_bundle_requests"`
	TotalRecords                   int                      `json:"total_records"`
	Offset                         int                      `json:"offset"`
	Records                        []ApplicationGraphRecord `json:"records"`
	NextOffset                     *int                     `json:"next_offset,omitempty"`
	InventoryComplete              bool                     `json:"inventory_complete"`
	CoverageComplete               bool                     `json:"coverage_complete"`
	ASARInventory                  *ASARInventoryReport     `json:"asar_inventory,omitempty"`
	EvidenceAuthority              string                   `json:"evidence_authority"`
	ExecutionPerformed             bool                     `json:"execution_performed"`
	NetworkInteraction             bool                     `json:"network_interaction"`
	Limitations                    []string                 `json:"limitations"`
}

func applicationFileNodeID(filePath, sourceSHA256 string) string {
	sum := sha256.Sum256([]byte("rr-file-module-v1\x00" + filePath + "\x00" + sourceSHA256))
	return "file:" + hex.EncodeToString(sum[:])
}

func applicationVirtualNodeID(module ApplicationVirtualModule) string {
	body, _ := json.Marshal(module)
	sum := sha256.Sum256(append([]byte("rr-virtual-module-v1\x00"), body...))
	return "virtual:" + hex.EncodeToString(sum[:])
}

func applicationGraphRecordID(record ApplicationGraphRecord) string {
	record.ID = ""
	body, _ := json.Marshal(record)
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func applicationFactRelation(fact JavaScriptFact, resolution, loader string) ModuleRelation {
	relation := ModuleRelation{
		ASTNode: fact.ASTNode, Kind: fact.Kind, Specifier: fact.Value,
		Resolution: resolution, Candidates: []string{}, Loader: loader,
		Bundle: bundleReference(fact.Bundle),
	}
	applyFactMetadata(&relation, fact)
	return relation
}

func applyFactMetadata(relation *ModuleRelation, fact JavaScriptFact) {
	relation.Dynamic = fact.Dynamic
	relation.LocalName = fact.LocalName
	relation.ExportName = fact.ExportName
	relation.ValueKind = fact.ValueKind
	relation.Authority = fact.Authority
	relation.EpistemicState = fact.EpistemicState
	if fact.Bundle != nil {
		relation.Bundle = bundleReference(fact.Bundle)
	}
}

func applicationBundleFactResolution(fact JavaScriptFact) string {
	switch fact.Kind {
	case "bundle-async-chunk-candidate":
		if fact.Dynamic {
			return "chunk-request-dynamic"
		}
		return "chunk-request-candidate"
	case "bundle-chunk":
		if fact.Dynamic {
			return "chunk-registration-dynamic"
		}
		return "chunk-registration-candidate"
	case "bundle-chunk-filename-template-candidate":
		return "chunk-filename-template-candidate"
	case "bundle-registration-candidate":
		return "runtime-registration-candidate"
	case "bundle-export-candidate", "bundle-export-object-candidate":
		return "export-candidate"
	case "bundle-runtime-cache-candidate":
		return "runtime-cache-candidate"
	case "bundle-runtime-loader-unknown":
		return "runtime-loader-unknown"
	case "bundle-loader-binding-unavailable":
		return "loader-binding-unavailable"
	case "bundle-table-boundary":
		return "module-table-boundary"
	case "bundle-target-ambiguous":
		return "bundle-target-ambiguous"
	case "bundle-target-dynamic":
		return "bundle-target-dynamic"
	case "bundle-target-unavailable":
		return "bundle-target-unavailable"
	default:
		return "static-bundle-fact-candidate"
	}
}

func applicationGraphVirtualSample(values []ApplicationVirtualModule, maxItems int) []ApplicationVirtualModule {
	if len(values) == 0 {
		return []ApplicationVirtualModule{}
	}
	out := make([]ApplicationVirtualModule, 0, min(len(values), maxItems))
	for _, value := range values[:min(len(values), maxItems)] {
		out = append(out, ApplicationVirtualModule{
			Path:         truncateApplicationSummaryText(value.Path, 256),
			Framework:    truncateApplicationSummaryText(value.Framework, 64),
			Runtime:      truncateApplicationSummaryText(value.Runtime, 256),
			Registration: value.Registration, ModuleIndex: value.ModuleIndex,
			ModuleKey: truncateApplicationSummaryText(value.ModuleKey, 256),
			KeyState:  value.KeyState, SourceSHA256: value.SourceSHA256,
		})
	}
	return out
}

func applicationGraphRecords(analysis applicationAnalysis) ([]ApplicationGraphRecord, ApplicationGraphReport, error) {
	report := ApplicationGraphReport{
		Path: analysis.abs, SHA256: analysis.hash, IdentityKind: analysis.identity,
		TotalModules: len(analysis.modules), TotalVirtualModules: len(analysis.virtual),
		TotalFactoryCandidates: len(analysis.virtual),
		Records:                []ApplicationGraphRecord{},
		InventoryComplete:      true, EvidenceAuthority: "static-artifact-inventory",
		ExecutionPerformed: false, NetworkInteraction: false,
		ASARInventory: analysis.asarInventory,
		Limitations: []string{
			"the graph includes selected file modules, virtual bundle factories, import/re-export/module requests, export/import bindings, runtime/chunk registrations and async chunk candidates",
			"all graph relationships are static AST candidates; a candidate does not prove runtime dispatch, module loading, reachability, final exports or execution",
			"Webpack/Rspack module factories are associated only when the existing literal module-table or wrapper-binding rules identify a candidate; dynamic, duplicate, unknown or spread keys remain unresolved or ambiguous",
			"chunk registrations and async chunk requests remain separate candidates; a unique literal concatenation filename template for the same runtime yields an inferred target candidate, not proof of file existence or fetch; dynamic IDs, publicPath, content hashes and computed filename maps remain unresolved, and multiple templates stay ambiguous",
			"case-sensitive Node default path candidates are retained; custom loaders, bundler/tsconfig aliases, external imports and runtime conditions remain unresolved",
			fmt.Sprintf("the graph contains a complete inventory digest; at most %d records are returned per page and additional records require a subsequent offset", MaxApplicationGraphPage),
			"no TypeScript/JSX transpilation, dependency loading, JavaScript execution, Electron startup or network interaction",
		},
	}
	fileIDs := make(map[string]string, len(analysis.modules))
	for _, module := range analysis.modules {
		fileIDs[module.Path] = applicationFileNodeID(module.Path, module.SHA256)
	}
	records := make([]ApplicationGraphRecord, 0, len(analysis.modules)+len(analysis.virtual)+256)
	for _, module := range analysis.modules {
		record := ApplicationGraphRecord{
			Type: "module", Kind: "file-module",
			NodeID:              fileIDs[module.Path],
			SourcePath:          truncateApplicationSummaryText(module.Path, 256),
			SourcePathTruncated: len(module.Path) > 256,
			SourceSHA256:        module.SHA256,
			Resolution:          map[bool]string{true: "available", false: "unavailable"}[module.Available],
			Reason:              truncateApplicationSummaryText(module.UnavailableReason, 160),
		}
		record.ID = applicationGraphRecordID(record)
		if len(records) >= MaxApplicationGraphRecords {
			return nil, report, fmt.Errorf("application graph records exceed %d", MaxApplicationGraphRecords)
		}
		records = append(records, record)
	}
	for _, module := range analysis.virtual {
		record := ApplicationGraphRecord{
			Type: "virtual-module", Kind: "bundle-module-candidate",
			NodeID:              applicationVirtualNodeID(module),
			SourcePath:          truncateApplicationSummaryText(module.Path, 256),
			SourcePathTruncated: len(module.Path) > 256,
			SourceSHA256:        module.SourceSHA256,
			Framework:           truncateApplicationSummaryText(module.Framework, 64),
			Runtime:             truncateApplicationSummaryText(module.Runtime, 256),
			Registration:        module.Registration, ModuleIndex: intPointer(module.ModuleIndex),
			ModuleKey: truncateApplicationSummaryText(module.ModuleKey, 256),
			KeyState:  module.KeyState, Resolution: "factory-candidate",
			Authority: "static-ast", EpistemicState: "inferred",
		}
		record.ID = applicationGraphRecordID(record)
		if len(records) >= MaxApplicationGraphRecords {
			return nil, report, fmt.Errorf("application graph records exceed %d", MaxApplicationGraphRecords)
		}
		records = append(records, record)
	}
	for _, module := range analysis.modules {
		report.TotalBundleFacts += module.BundleFactCount
		fromID := fileIDs[module.Path]
		for _, relation := range module.Relations {
			report.TotalRelations++
			switch relation.Kind {
			case "import", "re-export", "module-request", "import-binding":
				report.TotalImports++
			case "export-binding", "commonjs-export-candidate", "commonjs-export-member-candidate",
				"shadowed-export-assignment", "bundle-export-candidate", "bundle-export-object-candidate":
				report.TotalExports++
			case "bundle-module-request":
				report.TotalModuleRequests++
			case "bundle-entry-candidate":
				report.TotalEntryCandidates++
			case "bundle-async-chunk-candidate":
				report.TotalChunkCandidates++
			case "bundle-chunk":
				report.TotalChunkRegistrations++
			case "bundle-chunk-filename-template-candidate":
				report.TotalChunkFilenameTemplates++
			case "bundle-chunk-filename-map-candidate":
				if relation.Resolution == "static-template-expanded-candidate" {
					report.TotalChunkFilenameMappings++
				} else if relation.Resolution == "bundle-target-ambiguous" {
					report.AmbiguousChunkFilenameMappings++
				}
			case "bundle-registration-candidate":
				report.TotalRegistrations++
			}
			if relation.Dynamic {
				report.TotalDynamicRelations++
			}
			if relation.Kind == "bundle-module-request" {
				switch relation.Resolution {
				case "bundle-module-candidate":
					report.ResolvedBundleRequests++
				case "bundle-target-ambiguous":
					report.AmbiguousBundleRequests++
				case "bundle-target-unavailable", "bundle-target-dynamic":
					report.UnresolvedBundleRequests++
				}
			}

			record := ApplicationGraphRecord{
				Type: "relation", Kind: relation.Kind,
				FromNodeID:          fromID,
				SourcePath:          truncateApplicationSummaryText(module.Path, 256),
				SourcePathTruncated: len(module.Path) > 256,
				SourceSHA256:        module.SHA256,
				TargetPath:          truncateApplicationSummaryText(relation.Target, 256),
				TargetPathTruncated: len(relation.Target) > 256,
				Specifier:           truncateApplicationSummaryText(relation.Specifier, 256),
				SpecifierTruncated:  len(relation.Specifier) > 256,
				Resolution:          relation.Resolution, Loader: relation.Loader,
				Reason:  truncateApplicationSummaryText(relation.Reason, 160),
				ASTNode: relation.ASTNode, Dynamic: relation.Dynamic,
				Authority: relation.Authority, EpistemicState: relation.EpistemicState,
				LocalName:             truncateApplicationSummaryText(relation.LocalName, 128),
				ExportName:            truncateApplicationSummaryText(relation.ExportName, 128),
				ValueKind:             truncateApplicationSummaryText(relation.ValueKind, 64),
				CandidateCount:        len(relation.Candidates),
				CandidatePaths:        []string{},
				VirtualCandidateCount: len(relation.VirtualCandidates),
				VirtualCandidates:     applicationGraphVirtualSample(relation.VirtualCandidates, 3),
				CandidateNodeIDs:      []string{},
				PackageCount:          len(relation.Packages), Packages: []ApplicationPackageReference{},
			}
			if relation.Bundle != nil {
				record.Framework = truncateApplicationSummaryText(relation.Bundle.Framework, 64)
				record.Runtime = truncateApplicationSummaryText(relation.Bundle.Runtime, 256)
				record.Registration = relation.Bundle.Registration
				record.ModuleIndex = relation.Bundle.ModuleIndex
				record.ModuleKey = truncateApplicationSummaryText(relation.Bundle.ModuleKey, 256)
				record.KeyState = relation.Bundle.KeyState
			}
			for _, candidate := range relation.Candidates[:min(len(relation.Candidates), 3)] {
				record.CandidatePaths = append(record.CandidatePaths, truncateApplicationSummaryText(candidate, 256))
				if candidateID, ok := fileIDs[candidate]; ok {
					record.CandidateNodeIDs = append(record.CandidateNodeIDs, candidateID)
				}
			}
			for _, candidate := range relation.VirtualCandidates[:min(len(relation.VirtualCandidates), 3)] {
				record.CandidateNodeIDs = append(record.CandidateNodeIDs, applicationVirtualNodeID(candidate))
			}
			for _, packageRef := range relation.Packages[:min(len(relation.Packages), 3)] {
				record.Packages = append(record.Packages, ApplicationPackageReference{
					Path:   truncateApplicationSummaryText(packageRef.Path, 256),
					SHA256: packageRef.SHA256, Available: packageRef.Available,
				})
			}
			if len(relation.VirtualCandidates) == 1 {
				record.ToNodeID = applicationVirtualNodeID(relation.VirtualCandidates[0])
			} else if relation.Target != "" {
				if targetID, ok := fileIDs[relation.Target]; ok {
					record.ToNodeID = targetID
				}
			}
			record.ID = applicationGraphRecordID(record)
			if len(records) >= MaxApplicationGraphRecords {
				return nil, report, fmt.Errorf("application graph records exceed %d", MaxApplicationGraphRecords)
			}
			records = append(records, record)
		}
	}
	if len(records) > MaxApplicationGraphRecords {
		return nil, report, fmt.Errorf("application graph records exceed %d", MaxApplicationGraphRecords)
	}
	// Relations are placed first so the initial page is useful without requiring
	// a caller to page past thousands of file/factory node records.
	sortApplicationGraphRecords(records)
	report.TotalRecords = len(records)
	return records, report, nil
}

func intPointer(value int) *int { return &value }

func sortApplicationGraphRecords(records []ApplicationGraphRecord) {
	typeRank := func(recordType string) int {
		switch recordType {
		case "relation":
			return 0
		case "module":
			return 1
		default:
			return 2
		}
	}
	sort.Slice(records, func(i, j int) bool {
		left, right := records[i], records[j]
		if typeRank(left.Type) != typeRank(right.Type) {
			return typeRank(left.Type) < typeRank(right.Type)
		}
		if left.SourcePath != right.SourcePath {
			return left.SourcePath < right.SourcePath
		}
		if left.ASTNode != right.ASTNode {
			return left.ASTNode < right.ASTNode
		}
		if left.Kind != right.Kind {
			return left.Kind < right.Kind
		}
		return left.ID < right.ID
	})
}

func InspectApplicationGraph(root string, o PageOptions) (ApplicationGraphReport, error) {
	if o.Limit == 0 {
		o.Limit = MaxApplicationGraphPage
	}
	if o.Limit < 1 || o.Limit > MaxApplicationGraphPage {
		return ApplicationGraphReport{}, fmt.Errorf("application graph page limit must be 1..%d", MaxApplicationGraphPage)
	}
	analysis, err := analyzeApplication(root, o.ExpectedSHA256)
	if err != nil {
		return ApplicationGraphReport{}, err
	}
	records, report, err := applicationGraphRecords(analysis)
	if err != nil {
		return ApplicationGraphReport{}, err
	}
	graphHash := sha256.New()
	if err := json.NewEncoder(graphHash).Encode(analysis.modules); err != nil {
		return ApplicationGraphReport{}, fmt.Errorf("encode complete application graph digest: %w", err)
	}
	report.GraphSHA256 = hex.EncodeToString(graphHash.Sum(nil))
	start, end, err := page(o, len(records))
	if err != nil {
		return ApplicationGraphReport{}, err
	}
	report.Offset = start
	report.Records = records[start:end]
	report.CoverageComplete = start == 0 && end == len(records)
	if end < len(records) {
		report.NextOffset = &end
	}
	if err := projectionLimit(report); err != nil {
		return ApplicationGraphReport{}, err
	}
	return report, nil
}

type ApplicationGraphSummaryOptions struct {
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	SampleLimit    int    `json:"sample_limit,omitempty"`
}

type ApplicationGraphSummaryReport struct {
	Path                           string                   `json:"path"`
	SHA256                         string                   `json:"sha256"`
	IdentityKind                   string                   `json:"identity_kind"`
	GraphSHA256                    string                   `json:"graph_sha256"`
	TotalModules                   int                      `json:"total_modules"`
	TotalVirtualModules            int                      `json:"total_virtual_modules"`
	TotalRelations                 int                      `json:"total_relations"`
	TotalImports                   int                      `json:"total_imports"`
	TotalExports                   int                      `json:"total_exports"`
	TotalModuleRequests            int                      `json:"total_module_requests"`
	TotalEntryCandidates           int                      `json:"total_entry_candidates"`
	TotalChunkCandidates           int                      `json:"total_chunk_candidates"`
	TotalChunkRegistrations        int                      `json:"total_chunk_registrations"`
	TotalChunkFilenameTemplates    int                      `json:"total_chunk_filename_templates"`
	TotalChunkFilenameMappings     int                      `json:"total_chunk_filename_mappings"`
	AmbiguousChunkFilenameMappings int                      `json:"ambiguous_chunk_filename_mappings"`
	TotalRegistrations             int                      `json:"total_registrations"`
	TotalFactoryCandidates         int                      `json:"total_factory_candidates"`
	TotalBundleFacts               int                      `json:"total_bundle_facts"`
	TotalDynamicRelations          int                      `json:"total_dynamic_relations"`
	ResolvedBundleRequests         int                      `json:"resolved_bundle_requests"`
	AmbiguousBundleRequests        int                      `json:"ambiguous_bundle_requests"`
	UnresolvedBundleRequests       int                      `json:"unresolved_bundle_requests"`
	TotalRecords                   int                      `json:"total_records"`
	RecordSample                   []ApplicationGraphRecord `json:"record_sample"`
	SampleLimit                    int                      `json:"sample_limit"`
	SampleLimited                  bool                     `json:"sample_limited"`
	InventoryComplete              bool                     `json:"inventory_complete"`
	ASARInventory                  *ASARInventoryReport     `json:"asar_inventory,omitempty"`
	EvidenceAuthority              string                   `json:"evidence_authority"`
	ExecutionPerformed             bool                     `json:"execution_performed"`
	NetworkInteraction             bool                     `json:"network_interaction"`
	Limitations                    []string                 `json:"limitations"`
}

func applicationGraphDigest(modules []ApplicationModule) (string, error) {
	graphHash := sha256.New()
	if err := json.NewEncoder(graphHash).Encode(modules); err != nil {
		return "", fmt.Errorf("encode complete application graph digest: %w", err)
	}
	return hex.EncodeToString(graphHash.Sum(nil)), nil
}

func InspectApplicationGraphSummary(root string, o ApplicationGraphSummaryOptions) (ApplicationGraphSummaryReport, error) {
	if o.SampleLimit == 0 {
		o.SampleLimit = MaxApplicationGraphPage
	}
	if o.SampleLimit < 1 || o.SampleLimit > MaxApplicationGraphPage {
		return ApplicationGraphSummaryReport{}, fmt.Errorf("application graph summary sample limit must be 1..%d", MaxApplicationGraphPage)
	}
	analysis, err := analyzeApplication(root, o.ExpectedSHA256)
	if err != nil {
		return ApplicationGraphSummaryReport{}, err
	}
	records, base, err := applicationGraphRecords(analysis)
	if err != nil {
		return ApplicationGraphSummaryReport{}, err
	}
	graphSHA256, err := applicationGraphDigest(analysis.modules)
	if err != nil {
		return ApplicationGraphSummaryReport{}, err
	}
	report := ApplicationGraphSummaryReport{
		Path: base.Path, SHA256: base.SHA256, IdentityKind: base.IdentityKind,
		GraphSHA256:  graphSHA256,
		TotalModules: base.TotalModules, TotalVirtualModules: base.TotalVirtualModules,
		TotalRelations: base.TotalRelations, TotalImports: base.TotalImports,
		TotalExports: base.TotalExports, TotalModuleRequests: base.TotalModuleRequests,
		TotalEntryCandidates: base.TotalEntryCandidates, TotalChunkCandidates: base.TotalChunkCandidates,
		TotalChunkRegistrations: base.TotalChunkRegistrations, TotalRegistrations: base.TotalRegistrations,
		TotalChunkFilenameTemplates:    base.TotalChunkFilenameTemplates,
		TotalChunkFilenameMappings:     base.TotalChunkFilenameMappings,
		AmbiguousChunkFilenameMappings: base.AmbiguousChunkFilenameMappings,
		TotalFactoryCandidates:         base.TotalFactoryCandidates, TotalBundleFacts: base.TotalBundleFacts,
		TotalDynamicRelations: base.TotalDynamicRelations, ResolvedBundleRequests: base.ResolvedBundleRequests,
		AmbiguousBundleRequests: base.AmbiguousBundleRequests, UnresolvedBundleRequests: base.UnresolvedBundleRequests,
		TotalRecords: len(records), RecordSample: append([]ApplicationGraphRecord(nil), records[:min(len(records), o.SampleLimit)]...),
		SampleLimit: o.SampleLimit, SampleLimited: len(records) > o.SampleLimit,
		InventoryComplete: true, ASARInventory: base.ASARInventory,
		EvidenceAuthority: base.EvidenceAuthority, ExecutionPerformed: false,
		NetworkInteraction: false, Limitations: append([]string(nil), base.Limitations...),
	}
	report.Limitations = append(report.Limitations,
		fmt.Sprintf("the complete module graph is represented by graph_sha256 and aggregate counts; the first %d records are retained as a bounded sample", o.SampleLimit),
		"use app_javascript_graph with offset pages to inspect every graph record; each page is SHA-fenced to the original target",
	)
	if err := projectionLimit(report); err != nil {
		return ApplicationGraphSummaryReport{}, err
	}
	return report, nil
}
