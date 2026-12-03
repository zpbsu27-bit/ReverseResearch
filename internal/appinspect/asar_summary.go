package appinspect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode/utf8"
)

const MaxASARInventorySample = 128

type ASARInventoryOptions struct {
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	SampleLimit    int    `json:"sample_limit,omitempty"`
}

type ASARInventoryEntry struct {
	Path              string `json:"path"`
	PathTruncated     bool   `json:"path_truncated,omitempty"`
	Kind              string `json:"kind"`
	Size              int64  `json:"size"`
	Available         bool   `json:"available"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
	IntegrityState    string `json:"integrity_state"`
}

type ASARExtensionCount struct {
	Extension string `json:"extension"`
	Count     int    `json:"count"`
}

type ASARInventoryReport struct {
	Path                       string               `json:"path"`
	SHA256                     string               `json:"sha256"`
	TotalEntries               int                  `json:"total_entries"`
	InventorySHA256            string               `json:"inventory_sha256"`
	FileEntries                int                  `json:"file_entries"`
	DirectoryEntries           int                  `json:"directory_entries"`
	LinkEntries                int                  `json:"link_entries"`
	UnpackedEntries            int                  `json:"unpacked_entries"`
	AvailableEntries           int                  `json:"available_entries"`
	PackedBytes                int64                `json:"packed_bytes"`
	UnpackedBytes              int64                `json:"unpacked_bytes"`
	IntegrityDeclaredEntries   int                  `json:"integrity_declared_entries"`
	IntegrityVerifiedEntries   int                  `json:"integrity_verified_entries"`
	JavaScriptEntries          int                  `json:"javascript_entries"`
	JSONEntries                int                  `json:"json_entries"`
	PackageManifestEntries     int                  `json:"package_manifest_entries"`
	SourceMapEntries           int                  `json:"source_map_entries"`
	NativeAddonEntries         int                  `json:"native_addon_entries"`
	WebpackPathCandidatesCount int                  `json:"webpack_path_candidates_count"`
	WebpackPathCandidates      []string             `json:"webpack_path_candidates"`
	ExtensionCounts            []ASARExtensionCount `json:"extension_counts"`
	EntrySample                []ASARInventoryEntry `json:"entry_sample"`
	SampleLimit                int                  `json:"sample_limit"`
	SampleLimited              bool                 `json:"sample_limited"`
	InventoryComplete          bool                 `json:"inventory_complete"`
	EvidenceAuthority          string               `json:"evidence_authority"`
	ExecutionPerformed         bool                 `json:"execution_performed"`
	NetworkInteraction         bool                 `json:"network_interaction"`
	Limitations                []string             `json:"limitations"`
}

func InspectASARInventory(filePath string, o ASARInventoryOptions) (ASARInventoryReport, error) {
	if o.SampleLimit == 0 {
		o.SampleLimit = 64
	}
	if o.SampleLimit < 1 || o.SampleLimit > MaxASARInventorySample {
		return ASARInventoryReport{}, fmt.Errorf("ASAR sample limit must be 1..%d", MaxASARInventorySample)
	}
	body, abs, archiveSHA, err := readArtifact(filePath, MaxArtifactBytes, o.ExpectedSHA256)
	if err != nil {
		return ASARInventoryReport{}, err
	}
	entries, err := parseASAR(body)
	if err != nil {
		return ASARInventoryReport{}, err
	}
	report, err := summarizeASAREntries(abs, archiveSHA, entries, o.SampleLimit)
	if err != nil {
		return ASARInventoryReport{}, err
	}
	return *report, nil
}

func summarizeASAREntries(abs, archiveSHA string, entries []ASAREntry, sampleLimit int) (*ASARInventoryReport, error) {
	if sampleLimit == 0 {
		sampleLimit = 64
	}
	if sampleLimit < 1 || sampleLimit > MaxASARInventorySample {
		return nil, fmt.Errorf("ASAR sample limit must be 1..%d", MaxASARInventorySample)
	}
	inventoryHash := sha256.New()
	if err := json.NewEncoder(inventoryHash).Encode(entries); err != nil {
		return nil, fmt.Errorf("encode canonical ASAR inventory: %w", err)
	}
	report := &ASARInventoryReport{
		Path: abs, SHA256: archiveSHA, TotalEntries: len(entries),
		InventorySHA256:       hex.EncodeToString(inventoryHash.Sum(nil)),
		WebpackPathCandidates: []string{}, ExtensionCounts: []ASARExtensionCount{},
		EntrySample: []ASARInventoryEntry{}, SampleLimit: sampleLimit,
		InventoryComplete: true, EvidenceAuthority: "artifact-bytes",
		ExecutionPerformed: false, NetworkInteraction: false,
		Limitations: []string{
			fmt.Sprintf("the first %d archive entries are retained as a bounded sample; the complete normalized entry inventory is represented by inventory_sha256 and aggregate counts", sampleLimit),
			"external unpacked files are not read and ASAR links are not followed",
			"static archive inventory does not execute JavaScript, load Electron, resolve runtime paths, or perform network interaction",
			"declared SHA-256 integrity is verified only for packed entries whose integrity metadata is present",
		},
	}
	extensions := make(map[string]int)
	for _, entry := range entries {
		switch entry.Kind {
		case "directory":
			report.DirectoryEntries++
		case "link":
			report.LinkEntries++
		case "unpacked":
			report.FileEntries++
			report.UnpackedEntries++
			report.UnpackedBytes += entry.Size
		default:
			report.FileEntries++
		}
		if entry.Available {
			report.AvailableEntries++
			report.PackedBytes += entry.Size
		}
		if entry.IntegrityState != "not-declared" {
			report.IntegrityDeclaredEntries++
		}
		if entry.IntegrityState == "declared-sha256-verified" {
			report.IntegrityVerifiedEntries++
		}

		extension := strings.ToLower(path.Ext(entry.Path))
		if extension != "" && entry.Kind != "directory" {
			extensions[extension]++
		}
		switch extension {
		case ".js", ".mjs", ".cjs":
			report.JavaScriptEntries++
		case ".json":
			report.JSONEntries++
		case ".map":
			report.SourceMapEntries++
		case ".node":
			report.NativeAddonEntries++
		}
		if path.Base(entry.Path) == "package.json" {
			report.PackageManifestEntries++
		}
		lower := strings.ToLower(entry.Path)
		if strings.Contains(lower, "webpack") || strings.Contains(lower, "chunk") ||
			strings.Contains(lower, "bundle") || strings.Contains(lower, "renderer") ||
			strings.Contains(lower, "preload") || strings.Contains(lower, "main") {
			report.WebpackPathCandidatesCount++
			if len(report.WebpackPathCandidates) < 32 {
				report.WebpackPathCandidates = append(report.WebpackPathCandidates, truncateASARText(entry.Path, 256))
			}
		}
		if len(report.EntrySample) < sampleLimit {
			samplePath := truncateASARText(entry.Path, 256)
			report.EntrySample = append(report.EntrySample, ASARInventoryEntry{
				Path: samplePath, PathTruncated: samplePath != entry.Path,
				Kind: entry.Kind, Size: entry.Size, Available: entry.Available,
				UnavailableReason: truncateASARText(entry.UnavailableReason, 160),
				IntegrityState:    entry.IntegrityState,
			})
		}
	}
	report.SampleLimited = len(entries) > len(report.EntrySample)
	for extension, count := range extensions {
		report.ExtensionCounts = append(report.ExtensionCounts, ASARExtensionCount{Extension: extension, Count: count})
	}
	sort.Slice(report.ExtensionCounts, func(i, j int) bool {
		if report.ExtensionCounts[i].Count != report.ExtensionCounts[j].Count {
			return report.ExtensionCounts[i].Count > report.ExtensionCounts[j].Count
		}
		return report.ExtensionCounts[i].Extension < report.ExtensionCounts[j].Extension
	})
	return report, nil
}

func truncateASARText(value string, maxBytes int) string {
	if maxBytes <= 0 || len(value) <= maxBytes {
		return value
	}
	for maxBytes > 0 && !utf8.RuneStart(value[maxBytes]) {
		maxBytes--
	}
	return value[:maxBytes]
}
