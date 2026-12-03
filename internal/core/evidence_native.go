package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"reverseresearch/internal/evidenceplan"
	"reverseresearch/internal/targetidentity"
	"reverseresearch/internal/toolindex"
	"reverseresearch/internal/toolprocess"
)

const (
	nativeToolOutputLimit       = 16 << 20
	nativeInventoryMaxRecords   = 100000
	nativeInventoryMaxSections  = 4096
	nativeInventorySymbolSample = 1024
	nativeInventoryStringSample = 256
	nativeInventoryStringBytes  = 512
)

type radare2Info struct {
	Core struct {
		Format string `json:"format"`
		Size   int64  `json:"size"`
	} `json:"core"`
	Bin struct {
		Arch    string `json:"arch"`
		Bits    int    `json:"bits"`
		Bintype string `json:"bintype"`
		Class   string `json:"class"`
	} `json:"bin"`
}

type radare2StringRecord struct {
	VAddr     uint64 `json:"vaddr,omitempty"`
	PAddr     uint64 `json:"paddr,omitempty"`
	Size      int    `json:"size,omitempty"`
	Length    int    `json:"length,omitempty"`
	Section   string `json:"section,omitempty"`
	Type      string `json:"type,omitempty"`
	String    string `json:"string"`
	Truncated bool   `json:"truncated,omitempty"`
}

type radare2InventoryExcerpt struct {
	Path                 string                `json:"path"`
	SHA256               string                `json:"sha256"`
	Format               string                `json:"format"`
	BinaryType           string                `json:"binary_type"`
	Class                string                `json:"class,omitempty"`
	Arch                 string                `json:"arch"`
	Bits                 int                   `json:"bits"`
	Info                 json.RawMessage       `json:"info"`
	Sections             []json.RawMessage     `json:"sections"`
	ImportsSample        []json.RawMessage     `json:"imports_sample"`
	ImportsTotal         int                   `json:"imports_total"`
	ImportsSampleLimit   int                   `json:"imports_sample_limit"`
	ImportsSampleLimited bool                  `json:"imports_sample_limited"`
	ExportsSample        []json.RawMessage     `json:"exports_sample"`
	ExportsTotal         int                   `json:"exports_total"`
	ExportsSampleLimit   int                   `json:"exports_sample_limit"`
	ExportsSampleLimited bool                  `json:"exports_sample_limited"`
	StringsSample        []radare2StringRecord `json:"strings_sample"`
	StringsTotal         int                   `json:"strings_total"`
	StringsSampleLimit   int                   `json:"strings_sample_limit"`
	StringsSampleLimited bool                  `json:"strings_sample_limited"`
	RawOutputSHA256      string                `json:"raw_output_sha256"`
	RawOutputBytes       int                   `json:"raw_output_bytes"`
	Tool                 string                `json:"tool"`
	ToolVersion          string                `json:"tool_version,omitempty"`
	ToolSHA256           string                `json:"tool_sha256"`
	StderrSHA256         string                `json:"stderr_sha256,omitempty"`
	StderrExcerpt        string                `json:"stderr_excerpt,omitempty"`
	Limitations          []string              `json:"limitations"`
}

func executeRadare2Inventory(ctx context.Context, root string, identity targetidentity.Identity, step evidenceplan.StepResult, index toolindex.Index) (evidenceStepOutput, error) {
	tool, ok := index.ByName("radare2")
	if !ok || !tool.Available || tool.HealthStatus != "identity-verified" ||
		!isEvidenceSHA256(tool.ExecutableIdentity.SHA256) || tool.Path == "" {
		return evidenceStepOutput{}, errors.New("radare2 is not currently identity-verified")
	}
	plannedSHA := ""
	for _, status := range step.Tools {
		if strings.EqualFold(status.Name, "radare2") {
			plannedSHA = strings.ToLower(strings.TrimSpace(status.ExecutableSHA256))
			break
		}
	}
	if plannedSHA == "" || plannedSHA != strings.ToLower(tool.ExecutableIdentity.SHA256) {
		return evidenceStepOutput{}, errors.New("radare2 identity changed after task_prepare; rerun planning")
	}
	if tool.MutatesTarget || tool.RequiresNetwork || tool.RequiresAdmin {
		return evidenceStepOutput{}, errors.New("radare2 inventory is not permitted for a mutating, networked, or elevated tool profile")
	}
	if err := verifyEvidenceExecutable(tool.Path, tool.ExecutableIdentity); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("verify radare2 before execution: %w", err)
	}

	const script = "ij; iSj; iij; iEj; izj"
	command := "radare2 -q -e bin.relocs.apply=true -c '" + script + "' " + strconv.Quote(identity.Path)
	bounded, cancel := context.WithTimeout(ctx, evidenceStepTimeout)
	defer cancel()
	run := toolprocess.Run(bounded, tool.Path,
		[]string{"-q", "-e", "bin.relocs.apply=true", "-c", script, identity.Path},
		nativeToolOutputLimit, evidenceStepDiagnosticMax, root)
	if bounded.Err() != nil {
		return evidenceStepOutput{}, bounded.Err()
	}
	if err := verifyEvidenceExecutable(tool.Path, tool.ExecutableIdentity); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("verify radare2 after execution: %w", err)
	}
	if run.Err != nil || run.ExitCode != 0 {
		diagnostic := strings.TrimSpace(string(run.Stderr))
		if len(diagnostic) > 4096 {
			diagnostic = truncateEvidenceText(diagnostic, 4096)
		}
		return evidenceStepOutput{}, fmt.Errorf("radare2 inventory exited %d: %s", run.ExitCode, diagnostic)
	}
	if run.Truncated {
		return evidenceStepOutput{}, errors.New("radare2 inventory exceeded its bounded stdout or stderr limit")
	}
	return parseRadare2InventoryOutput(run.Stdout, run.Stderr, identity, tool, command)
}

func parseRadare2InventoryOutput(raw, stderr []byte, identity targetidentity.Identity, tool toolindex.Tool, command string) (evidenceStepOutput, error) {
	if len(raw) == 0 || len(raw) > nativeToolOutputLimit || !utf8.Valid(raw) {
		return evidenceStepOutput{}, errors.New("radare2 returned empty, oversized, or non-UTF-8 JSON output")
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	records := make([]string, 0, len(lines))
	for _, line := range lines {
		if line = strings.TrimSpace(line); line != "" {
			records = append(records, line)
		}
	}
	if len(records) != 5 {
		return evidenceStepOutput{}, fmt.Errorf("radare2 inventory returned %d JSON records; expected exactly 5", len(records))
	}
	if !strings.HasPrefix(records[0], "{") {
		return evidenceStepOutput{}, errors.New("radare2 file-info record is not a JSON object")
	}
	var info radare2Info
	if err := json.Unmarshal([]byte(records[0]), &info); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("decode radare2 file-info JSON: %w", err)
	}
	if info.Core.Format == "" || info.Core.Size != identity.Size ||
		info.Bin.Bintype == "" || info.Bin.Arch == "" || info.Bin.Bits <= 0 {
		return evidenceStepOutput{}, fmt.Errorf("radare2 file-info does not match the pinned target size/format: size=%d expected=%d format=%q binary_type=%q arch=%q bits=%d",
			info.Core.Size, identity.Size, info.Core.Format, info.Bin.Bintype, info.Bin.Arch, info.Bin.Bits)
	}
	parseArray := func(label, line string) ([]json.RawMessage, error) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "[") {
			return nil, fmt.Errorf("radare2 %s record is not a JSON array", label)
		}
		var values []json.RawMessage
		if err := json.Unmarshal([]byte(line), &values); err != nil {
			return nil, fmt.Errorf("decode radare2 %s JSON: %w", label, err)
		}
		if len(values) > nativeInventoryMaxRecords {
			return nil, fmt.Errorf("radare2 %s count %d exceeds the bounded inventory limit %d",
				label, len(values), nativeInventoryMaxRecords)
		}
		return values, nil
	}
	sections, err := parseArray("sections", records[1])
	if err != nil {
		return evidenceStepOutput{}, err
	}
	if len(sections) == 0 || len(sections) > nativeInventoryMaxSections {
		return evidenceStepOutput{}, fmt.Errorf("radare2 section count %d is outside the accepted range 1..%d", len(sections), nativeInventoryMaxSections)
	}
	imports, err := parseArray("imports", records[2])
	if err != nil {
		return evidenceStepOutput{}, err
	}
	exports, err := parseArray("exports", records[3])
	if err != nil {
		return evidenceStepOutput{}, err
	}
	importSampleCount := min(len(imports), nativeInventorySymbolSample)
	exportSampleCount := min(len(exports), nativeInventorySymbolSample)
	importSample := append([]json.RawMessage(nil), imports[:importSampleCount]...)
	exportSample := append([]json.RawMessage(nil), exports[:exportSampleCount]...)
	stringLine := strings.TrimSpace(records[4])
	if !strings.HasPrefix(stringLine, "[") {
		return evidenceStepOutput{}, errors.New("radare2 strings record is not a JSON array")
	}
	var allStrings []radare2StringRecord
	if err := json.Unmarshal([]byte(stringLine), &allStrings); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("decode radare2 strings JSON: %w", err)
	}
	sampleCount := min(len(allStrings), nativeInventoryStringSample)
	sample := append([]radare2StringRecord(nil), allStrings[:sampleCount]...)
	for i := range sample {
		if len(sample[i].String) > nativeInventoryStringBytes {
			sample[i].String = truncateEvidenceText(sample[i].String, nativeInventoryStringBytes)
			sample[i].Truncated = true
		}
	}
	rawHash := sha256.Sum256(raw)
	excerpt := radare2InventoryExcerpt{
		Path: identity.Path, SHA256: identity.SHA256,
		Format: info.Core.Format, BinaryType: info.Bin.Bintype, Class: info.Bin.Class,
		Arch: info.Bin.Arch, Bits: info.Bin.Bits,
		Info:     append(json.RawMessage(nil), []byte(records[0])...),
		Sections: sections, ImportsSample: importSample, ImportsTotal: len(imports),
		ImportsSampleLimit: nativeInventorySymbolSample, ImportsSampleLimited: len(imports) > importSampleCount,
		ExportsSample: exportSample, ExportsTotal: len(exports),
		ExportsSampleLimit: nativeInventorySymbolSample, ExportsSampleLimited: len(exports) > exportSampleCount,
		StringsSample: sample, StringsTotal: len(allStrings),
		StringsSampleLimit:   nativeInventoryStringSample,
		StringsSampleLimited: len(allStrings) > sampleCount,
		RawOutputSHA256:      hex.EncodeToString(rawHash[:]), RawOutputBytes: len(raw),
		Tool: "radare2", ToolVersion: tool.Version, ToolSHA256: tool.ExecutableIdentity.SHA256,
		Limitations: []string{
			fmt.Sprintf("the first %d radare2 import records are retained; the full import list is represented by its count and raw-output SHA-256, not persisted", nativeInventorySymbolSample),
			fmt.Sprintf("the first %d radare2 export records are retained; the full export list is represented by its count and raw-output SHA-256, not persisted", nativeInventorySymbolSample),
			fmt.Sprintf("the first %d radare2 string records are retained; the full string list is represented by its count and raw-output SHA-256, not persisted", nativeInventoryStringSample),
			"this is a read-only static inventory; it does not establish runtime loading, reachability, or program behavior",
		},
	}
	if len(stderr) > 0 {
		stderrHash := sha256.Sum256(stderr)
		excerpt.StderrSHA256 = hex.EncodeToString(stderrHash[:])
		excerpt.StderrExcerpt = truncateEvidenceText(strings.ToValidUTF8(string(stderr), "�"), 4096)
		excerpt.Limitations = append(excerpt.Limitations, "radare2 emitted diagnostics on stderr; the bounded diagnostic excerpt and SHA-256 are retained")
	}
	body, err := json.MarshalIndent(excerpt, "", "  ")
	if err != nil {
		return evidenceStepOutput{}, fmt.Errorf("encode native inventory Evidence: %w", err)
	}
	if len(body) > evidenceStepOutputLimit {
		return evidenceStepOutput{}, fmt.Errorf("native inventory Evidence excerpt exceeds %d bytes", evidenceStepOutputLimit)
	}
	recordCount := len(sections) + len(imports) + len(exports) + len(allStrings)
	return evidenceStepOutput{
		Raw: body, Command: command, Tool: "radare2", ToolSHA256: tool.ExecutableIdentity.SHA256,
		ExitCode: 0, Records: recordCount,
		Summary:      "Native headers, sections, imports, exports, and bounded strings captured for target SHA-256 " + identity.SHA256,
		EvidenceKind: "native-inventory",
		Notes: fmt.Sprintf("step=radare2-inventory; format=%s; arch=%s; bits=%d; sections=%d; imports_total=%d; imports_sampled=%d; exports_total=%d; exports_sampled=%d; strings_total=%d; strings_sampled=%d; raw_output_bytes=%d; raw_output_sha256=%s",
			info.Core.Format, info.Bin.Arch, info.Bin.Bits, len(sections), len(imports), len(importSample), len(exports), len(exportSample),
			len(allStrings), len(sample), len(raw), hex.EncodeToString(rawHash[:])),
		ReproCommand: command,
		Limitations:  append([]string(nil), excerpt.Limitations...),
	}, nil
}

func truncateEvidenceText(value string, maxBytes int) string {
	if maxBytes <= 0 || len(value) <= maxBytes {
		return value
	}
	for maxBytes > 0 && !utf8.RuneStart(value[maxBytes]) {
		maxBytes--
	}
	return value[:maxBytes]
}
