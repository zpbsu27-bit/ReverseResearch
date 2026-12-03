package appinspect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reverseresearch/internal/recordio"
	"strings"
)

type ApplicationSummaryOptions struct {
	ExpectedSHA256      string `json:"expected_sha256,omitempty"`
	ModuleSampleLimit   int    `json:"module_sample_limit,omitempty"`
	FactSampleLimit     int    `json:"fact_sample_limit,omitempty"`
	RelationSampleLimit int    `json:"relation_sample_limit,omitempty"`
}

type ApplicationFactSummary struct {
	Kind           string `json:"kind"`
	Callee         string `json:"callee,omitempty"`
	Value          string `json:"value,omitempty"`
	Module         string `json:"module,omitempty"`
	LocalName      string `json:"local_name,omitempty"`
	ExportName     string `json:"export_name,omitempty"`
	Dynamic        bool   `json:"dynamic"`
	EpistemicState string `json:"epistemic_state"`
	Framework      string `json:"framework,omitempty"`
	Runtime        string `json:"runtime,omitempty"`
	Registration   int    `json:"registration,omitempty"`
	ModuleIndex    *int   `json:"module_index,omitempty"`
	ModuleKey      string `json:"module_key,omitempty"`
}

type ApplicationRelationSummary struct {
	Kind        string   `json:"kind"`
	Specifier   string   `json:"specifier"`
	Resolution  string   `json:"resolution"`
	Loader      string   `json:"loader"`
	Reason      string   `json:"reason,omitempty"`
	Target      string   `json:"selected_target,omitempty"`
	Candidates  []string `json:"candidates,omitempty"`
	Framework   string   `json:"framework,omitempty"`
	Runtime     string   `json:"runtime,omitempty"`
	ModuleIndex *int     `json:"module_index,omitempty"`
	ModuleKey   string   `json:"module_key,omitempty"`
}

type ApplicationModuleSummary struct {
	Path               string                       `json:"path"`
	PathTruncated      bool                         `json:"path_truncated,omitempty"`
	SHA256             string                       `json:"sha256"`
	Available          bool                         `json:"available"`
	UnavailableReason  string                       `json:"unavailable_reason,omitempty"`
	FactCount          int                          `json:"fact_count"`
	RelationCount      int                          `json:"relation_count"`
	ElectronCandidates int                          `json:"electron_candidates"`
	EndpointCandidates int                          `json:"endpoint_candidates"`
	ImportBindings     int                          `json:"import_bindings"`
	ExportFacts        int                          `json:"export_facts"`
	BundleFactCount    int                          `json:"bundle_fact_count"`
	VirtualModuleCount int                          `json:"virtual_module_count"`
	BundleFacts        []ApplicationFactSummary     `json:"bundle_facts,omitempty"`
	Relations          []ApplicationRelationSummary `json:"relations,omitempty"`
}

type ApplicationSummaryReport struct {
	Path                    string                     `json:"path"`
	SHA256                  string                     `json:"sha256"`
	IdentityKind            string                     `json:"identity_kind"`
	ASARInventory           *ASARInventoryReport       `json:"asar_inventory,omitempty"`
	TotalModules            int                        `json:"total_modules"`
	TotalVirtualModules     int                        `json:"total_virtual_modules"`
	SelectedInputs          int                        `json:"selected_inputs"`
	PackageManifests        int                        `json:"package_manifests"`
	ResolutionProfile       string                     `json:"resolution_profile"`
	BundlerProfile          string                     `json:"bundler_profile"`
	ModuleGraphSHA256       string                     `json:"module_graph_sha256"`
	TotalFacts              int                        `json:"total_facts"`
	TotalRelations          int                        `json:"total_relations"`
	TotalBundleFacts        int                        `json:"total_bundle_facts"`
	TotalElectronCandidates int                        `json:"total_electron_candidates"`
	TotalEndpointCandidates int                        `json:"total_endpoint_candidates"`
	TotalImportBindings     int                        `json:"total_import_bindings"`
	TotalExportFacts        int                        `json:"total_export_facts"`
	ModuleSample            []ApplicationModuleSummary `json:"module_sample"`
	ModuleSampleLimit       int                        `json:"module_sample_limit"`
	ModuleSampleLimited     bool                       `json:"module_sample_limited"`
	InventoryComplete       bool                       `json:"inventory_complete"`
	EvidenceAuthority       string                     `json:"evidence_authority"`
	ExecutionPerformed      bool                       `json:"execution_performed"`
	NetworkInteraction      bool                       `json:"network_interaction"`
	Limitations             []string                   `json:"limitations"`
}

type applicationAnalysis struct {
	inputs        []applicationInput
	abs           string
	hash          string
	identity      string
	resolver      *applicationResolver
	modules       []ApplicationModule
	virtual       []ApplicationVirtualModule
	asarInventory *ASARInventoryReport
}

func analyzeApplication(root, expectedSHA256 string) (applicationAnalysis, error) {
	inputs, abs, hash, identity, asarInventory, err := applicationInputsWithASAR(root)
	if err != nil {
		return applicationAnalysis{}, err
	}
	if err := recordio.CheckExpectedSHA256(hash, expectedSHA256); err != nil {
		return applicationAnalysis{}, err
	}
	resolver, err := newApplicationResolver(inputs)
	if err != nil {
		return applicationAnalysis{}, err
	}
	analyses := make(map[string][]JavaScriptFact)
	virtual := make([]ApplicationVirtualModule, 0)
	for _, item := range inputs {
		if item.kind != "javascript" || item.reason != "" {
			continue
		}
		facts, err := javascriptFacts(item.content)
		if err != nil {
			return applicationAnalysis{}, errors.New("a selected JavaScript module is malformed, unsupported or exceeds analysis budgets")
		}
		analyses[item.name] = facts
		for _, fact := range facts {
			if fact.Kind == "bundle-module-candidate" {
				virtual = append(virtual, applicationVirtualModule(item.name, fact.Bundle))
				if len(virtual) > 8192 {
					return applicationAnalysis{}, errors.New("application virtual modules exceed 8192")
				}
			}
		}
	}
	virtualIndex := newApplicationBundleIndex(virtual)

	modules := make([]ApplicationModule, 0, len(inputs))
	for _, item := range inputs {
		if item.kind != "javascript" {
			continue
		}
		module := ApplicationModule{
			Path: item.name, SHA256: item.hash, Available: item.reason == "",
			UnavailableReason: item.reason, Relations: []ModuleRelation{},
		}
		if item.reason == "" {
			facts := analyses[item.name]
			module.FactCount = len(facts)
			module.ExportPreviewComplete = true
			module.BundlePreviewComplete = true
			for _, fact := range facts {
				if strings.HasPrefix(fact.Kind, "bundle-") {
					module.BundleFactCount++
					if len(module.BundlePreview) < 64 {
						module.BundlePreview = append(module.BundlePreview, fact)
					} else {
						module.BundlePreviewComplete = false
					}
				}
				switch fact.Kind {
				case "bundle-module-candidate":
					module.VirtualModules = append(module.VirtualModules, applicationVirtualModule(item.name, fact.Bundle))
				case "bundle-module-request", "bundle-entry-candidate":
					relation := virtualIndex.relation(item.name, fact)
					applyFactMetadata(&relation, fact)
					module.Relations = append(module.Relations, relation)
				case "import", "re-export", "module-request":
					relation := resolver.relation(item.name, fact)
					applyFactMetadata(&relation, fact)
					module.Relations = append(module.Relations, relation)
				case "import-binding":
					module.ImportBindings++
					module.Relations = append(module.Relations, applicationFactRelation(fact, "binding-candidate", "import-binding"))
				case "export-binding", "commonjs-export-candidate", "commonjs-export-member-candidate", "shadowed-export-assignment", "bundle-export-candidate", "bundle-export-object-candidate":
					module.ExportFacts++
					if len(module.ExportPreview) < 20 {
						module.ExportPreview = append(module.ExportPreview, fact)
					} else {
						module.ExportPreviewComplete = false
					}
					module.Relations = append(module.Relations, applicationFactRelation(fact, "export-candidate", "export"))
				case "electron-api-candidate", "electron-window-candidate":
					module.ElectronCandidates++
				case "endpoint-candidate":
					module.EndpointCandidates++
				default:
					if strings.HasPrefix(fact.Kind, "bundle-") {
						module.Relations = append(module.Relations, applicationFactRelation(
							fact, applicationBundleFactResolution(fact), "bundler-static",
						))
					}
				}
			}
		}
		module.RelationCount = len(module.Relations)
		module.RelationPreviewComplete = true
		modules = append(modules, module)
	}
	applyApplicationChunkFilenameMappings(modules)
	// Detect source changes while composing the graph. For ASAR, rehash the
	// captured archive without reparsing its already-validated header/entries.
	if asarInventory != nil {
		_, _, final, err := readArtifact(root, MaxArtifactBytes, hash)
		if err != nil {
			return applicationAnalysis{}, err
		}
		if final != hash {
			return applicationAnalysis{}, errors.New("application changed during static projection")
		}
	} else {
		_, _, final, _, err := applicationInputs(root)
		if err != nil {
			return applicationAnalysis{}, err
		}
		if final != hash {
			return applicationAnalysis{}, errors.New("application changed during static projection")
		}
	}
	return applicationAnalysis{
		inputs: inputs, abs: abs, hash: hash, identity: identity,
		resolver: resolver, modules: modules, virtual: virtual, asarInventory: asarInventory,
	}, nil
}

func InspectApplicationSummary(root string, o ApplicationSummaryOptions) (ApplicationSummaryReport, error) {
	if o.ModuleSampleLimit == 0 {
		o.ModuleSampleLimit = 8
	}
	if o.FactSampleLimit == 0 {
		o.FactSampleLimit = 4
	}
	if o.RelationSampleLimit == 0 {
		o.RelationSampleLimit = 3
	}
	if o.ModuleSampleLimit < 1 || o.ModuleSampleLimit > 8 ||
		o.FactSampleLimit < 1 || o.FactSampleLimit > 4 ||
		o.RelationSampleLimit < 1 || o.RelationSampleLimit > 3 {
		return ApplicationSummaryReport{}, errors.New("application summary sample limits exceed the bounded 8-module/4-fact/3-relation profile")
	}
	analysis, err := analyzeApplication(root, o.ExpectedSHA256)
	if err != nil {
		return ApplicationSummaryReport{}, err
	}
	graphHash := sha256.New()
	if err := json.NewEncoder(graphHash).Encode(analysis.modules); err != nil {
		return ApplicationSummaryReport{}, fmt.Errorf("encode application module inventory digest: %w", err)
	}
	report := ApplicationSummaryReport{
		Path: analysis.abs, SHA256: analysis.hash, IdentityKind: analysis.identity, ASARInventory: analysis.asarInventory,
		TotalModules: len(analysis.modules), TotalVirtualModules: len(analysis.virtual),
		SelectedInputs: len(analysis.inputs), PackageManifests: len(analysis.resolver.packages),
		ResolutionProfile: "node-24.19-default-static-path-candidates",
		BundlerProfile:    "webpack-rspack-esbuild-static-v1",
		ModuleGraphSHA256: hex.EncodeToString(graphHash.Sum(nil)),
		ModuleSample:      []ApplicationModuleSummary{}, ModuleSampleLimit: o.ModuleSampleLimit,
		InventoryComplete: true, EvidenceAuthority: "static-artifact-inventory",
		ExecutionPerformed: false, NetworkInteraction: false,
		Limitations: []string{
			"selected JS/JSON/native-addon bytes and directory/unread-file/link boundaries; .git/.tmp directories omitted; 2048 selected files, 8192 path boundaries, 1 MiB per file and 32 MiB selected bytes",
			"case-sensitive logical paths and Node default conditions node/node-addons/module-sync/import or require/default; custom loaders, bundler/tsconfig aliases, recursive or external imports targets remain unresolved",
			"path candidates do not establish module loading, execution, exports compatibility or native-addon ABI; original specifiers and selected targets retain URL suffixes",
			"no dependency downloads, JavaScript execution, Electron startup, or network interaction",
			fmt.Sprintf("the first %d module summaries are retained; the complete module inventory is represented by module_graph_sha256 and aggregate counts", o.ModuleSampleLimit),
			fmt.Sprintf("each sampled module retains up to %d bundle facts and %d module relations; omitted preview records remain represented by module counts and module_graph_sha256", o.FactSampleLimit, o.RelationSampleLimit),
			"Webpack/Rspack/esbuild factory and runtime matches are static candidates, not proof of runtime module loading or chunk reachability",
		},
	}
	for _, module := range analysis.modules {
		report.TotalFacts += module.FactCount
		report.TotalRelations += len(module.Relations)
		report.TotalBundleFacts += module.BundleFactCount
		report.TotalElectronCandidates += module.ElectronCandidates
		report.TotalEndpointCandidates += module.EndpointCandidates
		report.TotalImportBindings += module.ImportBindings
		report.TotalExportFacts += module.ExportFacts
		if !module.ExportPreviewComplete || !module.BundlePreviewComplete || len(module.Relations) > o.RelationSampleLimit {
			report.ModuleSampleLimited = true
		}
	}
	report.ModuleSampleLimited = report.ModuleSampleLimited || len(analysis.modules) > o.ModuleSampleLimit
	for _, module := range analysis.modules[:min(len(analysis.modules), o.ModuleSampleLimit)] {
		samplePath := truncateApplicationSummaryText(module.Path, 256)
		sample := ApplicationModuleSummary{
			Path: samplePath, PathTruncated: samplePath != module.Path,
			SHA256: module.SHA256, Available: module.Available,
			UnavailableReason: truncateApplicationSummaryText(module.UnavailableReason, 160),
			FactCount:         module.FactCount, RelationCount: len(module.Relations),
			ElectronCandidates: module.ElectronCandidates, EndpointCandidates: module.EndpointCandidates,
			ImportBindings: module.ImportBindings, ExportFacts: module.ExportFacts,
			BundleFactCount: module.BundleFactCount, VirtualModuleCount: len(module.VirtualModules),
			BundleFacts: []ApplicationFactSummary{}, Relations: []ApplicationRelationSummary{},
		}
		appendBundleFact := func(fact JavaScriptFact) {
			if len(sample.BundleFacts) >= o.FactSampleLimit {
				return
			}
			item := ApplicationFactSummary{
				Kind: fact.Kind, Callee: truncateApplicationSummaryText(fact.Callee, 128),
				Value:      truncateApplicationSummaryText(fact.Value, 256),
				Module:     truncateApplicationSummaryText(fact.Module, 256),
				LocalName:  truncateApplicationSummaryText(fact.LocalName, 128),
				ExportName: truncateApplicationSummaryText(fact.ExportName, 128),
				Dynamic:    fact.Dynamic, EpistemicState: fact.EpistemicState,
			}
			if fact.Bundle != nil {
				item.Framework, item.Runtime = fact.Bundle.Framework, fact.Bundle.Runtime
				item.Registration, item.ModuleIndex, item.ModuleKey = fact.Bundle.Registration, fact.Bundle.ModuleIndex, fact.Bundle.ModuleKey
			}
			sample.BundleFacts = append(sample.BundleFacts, item)
		}
		selectedFacts := make(map[int]bool)
		for _, preferredKind := range []string{
			"bundle-module-candidate", "bundle-module-request",
			"bundle-entry-candidate", "bundle-chunk", "bundle-registration-candidate",
		} {
			for i, fact := range module.BundlePreview {
				if !selectedFacts[i] && fact.Kind == preferredKind {
					appendBundleFact(fact)
					selectedFacts[i] = true
					break
				}
			}
			if len(sample.BundleFacts) >= o.FactSampleLimit {
				break
			}
		}
		for i, fact := range module.BundlePreview {
			if !selectedFacts[i] && len(sample.BundleFacts) < o.FactSampleLimit {
				appendBundleFact(fact)
			}
		}
		for _, relation := range module.Relations {
			if len(sample.Relations) >= o.RelationSampleLimit {
				break
			}
			item := ApplicationRelationSummary{
				Kind: relation.Kind, Specifier: truncateApplicationSummaryText(relation.Specifier, 256),
				Resolution: relation.Resolution, Loader: relation.Loader,
				Reason:     truncateApplicationSummaryText(relation.Reason, 160),
				Target:     truncateApplicationSummaryText(relation.Target, 256),
				Candidates: []string{},
			}
			for _, candidate := range relation.Candidates {
				if len(item.Candidates) >= 3 {
					break
				}
				item.Candidates = append(item.Candidates, truncateApplicationSummaryText(candidate, 256))
			}
			if relation.Bundle != nil {
				item.Framework, item.Runtime = relation.Bundle.Framework, relation.Bundle.Runtime
				item.ModuleIndex, item.ModuleKey = relation.Bundle.ModuleIndex, relation.Bundle.ModuleKey
			}
			sample.Relations = append(sample.Relations, item)
		}
		report.ModuleSample = append(report.ModuleSample, sample)
	}
	if err := projectionLimit(report); err != nil {
		return ApplicationSummaryReport{}, err
	}
	return report, nil
}

func truncateApplicationSummaryText(value string, maxBytes int) string {
	if maxBytes <= 0 || len(value) <= maxBytes {
		return value
	}
	for maxBytes > 0 && value[maxBytes]&0xc0 == 0x80 {
		maxBytes--
	}
	return value[:maxBytes]
}
