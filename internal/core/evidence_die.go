package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"reverseresearch/internal/evidenceplan"
	"reverseresearch/internal/targetidentity"
	"reverseresearch/internal/toolindex"
	"reverseresearch/internal/toolprocess"
)

const (
	dieToolOutputLimit      = 4 << 20
	dieSignatureSampleLimit = 256
	dieEntropyRecordLimit   = 4096
)

type dieSignatureValue struct {
	Info    string `json:"info"`
	Name    string `json:"name"`
	String  string `json:"string"`
	Type    string `json:"type"`
	Version string `json:"version"`
}

type dieDetection struct {
	FileType       string              `json:"filetype"`
	Info           string              `json:"info"`
	Offset         string              `json:"offset"`
	ParentFilePart string              `json:"parentfilepart"`
	Size           string              `json:"size"`
	Values         []dieSignatureValue `json:"values"`
}

type dieSignatureReport struct {
	Detects []dieDetection `json:"detects"`
}

type dieEntropyRecord struct {
	Entropy float64 `json:"entropy"`
	Name    string  `json:"name"`
	Offset  int64   `json:"offset"`
	Size    int64   `json:"size"`
	Status  string  `json:"status"`
}

type dieEntropyReport struct {
	Records []dieEntropyRecord `json:"records"`
	Status  string             `json:"status"`
	Total   float64            `json:"total"`
}

type dieSignatureSample struct {
	FileType       string `json:"file_type"`
	ParentFilePart string `json:"parent_file_part"`
	Offset         string `json:"offset"`
	Size           string `json:"size"`
	Info           string `json:"info,omitempty"`
	Name           string `json:"name"`
	String         string `json:"string"`
	Type           string `json:"type"`
	Version        string `json:"version,omitempty"`
	Truncated      bool   `json:"truncated,omitempty"`
}

type dieSignatureExcerpt struct {
	Path                   string               `json:"path"`
	SHA256                 string               `json:"sha256"`
	Size                   int64                `json:"size"`
	FileType               string               `json:"file_type"`
	DetectionCount         int                  `json:"detection_count"`
	SignatureTotal         int                  `json:"signature_total"`
	SignatureSample        []dieSignatureSample `json:"signature_sample"`
	SignatureSampleLimit   int                  `json:"signature_sample_limit"`
	SignatureSampleLimited bool                 `json:"signature_sample_limited"`
	EntropyStatus          string               `json:"entropy_status"`
	EntropyTotal           float64              `json:"entropy_total"`
	EntropyRecords         []dieEntropyRecord   `json:"entropy_records"`
	SignatureOutputSHA256  string               `json:"signature_output_sha256"`
	EntropyOutputSHA256    string               `json:"entropy_output_sha256"`
	RawOutputSHA256        string               `json:"raw_output_sha256"`
	RawOutputBytes         int                  `json:"raw_output_bytes"`
	Tool                   string               `json:"tool"`
	ToolVersion            string               `json:"tool_version,omitempty"`
	ToolSHA256             string               `json:"tool_sha256"`
	StderrSHA256           string               `json:"stderr_sha256,omitempty"`
	StderrExcerpt          string               `json:"stderr_excerpt,omitempty"`
	Limitations            []string             `json:"limitations"`
}

func executeDieSignature(ctx context.Context, root string, identity targetidentity.Identity, step evidenceplan.StepResult, index toolindex.Index) (evidenceStepOutput, error) {
	tool, ok := index.ByName("die")
	if !ok || !tool.Available || tool.HealthStatus != "identity-verified" ||
		!isEvidenceSHA256(tool.ExecutableIdentity.SHA256) || tool.Path == "" {
		return evidenceStepOutput{}, errors.New("DiE CLI is not currently identity-verified")
	}
	plannedSHA := ""
	for _, status := range step.Tools {
		if strings.EqualFold(status.Name, "die") {
			plannedSHA = strings.ToLower(strings.TrimSpace(status.ExecutableSHA256))
			break
		}
	}
	if plannedSHA == "" || plannedSHA != strings.ToLower(tool.ExecutableIdentity.SHA256) {
		return evidenceStepOutput{}, errors.New("DiE CLI identity changed after task_prepare; rerun planning")
	}
	if tool.MutatesTarget || tool.RequiresNetwork || tool.RequiresAdmin {
		return evidenceStepOutput{}, errors.New("DiE signature triage is not permitted for a mutating, networked, or elevated tool profile")
	}
	if err := verifyEvidenceExecutable(tool.Path, tool.ExecutableIdentity); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("verify DiE CLI before execution: %w", err)
	}

	bounded, cancel := context.WithTimeout(ctx, evidenceStepTimeout)
	defer cancel()
	signatureRun := toolprocess.Run(bounded, tool.Path,
		[]string{"--json", identity.Path}, dieToolOutputLimit, evidenceStepDiagnosticMax, root)
	if bounded.Err() != nil {
		return evidenceStepOutput{}, bounded.Err()
	}
	if err := verifyEvidenceExecutable(tool.Path, tool.ExecutableIdentity); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("verify DiE CLI after signature scan: %w", err)
	}
	if err := validateDieRun("signature", signatureRun); err != nil {
		return evidenceStepOutput{}, err
	}

	if err := verifyEvidenceExecutable(tool.Path, tool.ExecutableIdentity); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("verify DiE CLI before entropy scan: %w", err)
	}

	entropyRun := toolprocess.Run(bounded, tool.Path,
		[]string{"--json", "--info", "--entropy", identity.Path},
		dieToolOutputLimit, evidenceStepDiagnosticMax, root)
	if bounded.Err() != nil {
		return evidenceStepOutput{}, bounded.Err()
	}
	if err := verifyEvidenceExecutable(tool.Path, tool.ExecutableIdentity); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("verify DiE CLI after entropy scan: %w", err)
	}
	if err := validateDieRun("entropy", entropyRun); err != nil {
		return evidenceStepOutput{}, err
	}

	command := "diec --json " + strconv.Quote(identity.Path) +
		"; diec --json --info --entropy " + strconv.Quote(identity.Path)
	diagnostics := append(append([]byte(nil), signatureRun.Stderr...), entropyRun.Stderr...)
	return parseDieSignatureOutput(signatureRun.Stdout, entropyRun.Stdout, diagnostics, identity, tool, command)
}

func validateDieRun(label string, run toolprocess.Result) error {
	if run.Err != nil || run.ExitCode != 0 {
		diagnostic := strings.TrimSpace(string(run.Stderr))
		if len(diagnostic) > 4096 {
			diagnostic = truncateEvidenceText(diagnostic, 4096)
		}
		return fmt.Errorf("DiE %s scan exited %d: %s", label, run.ExitCode, diagnostic)
	}
	if run.Truncated {
		return fmt.Errorf("DiE %s scan exceeded its bounded stdout or stderr limit", label)
	}
	if len(run.Stdout) == 0 || !utf8.Valid(run.Stdout) {
		return fmt.Errorf("DiE %s scan returned empty or non-UTF-8 JSON output", label)
	}
	return nil
}

func parseDieSignatureOutput(signatureRaw, entropyRaw, stderr []byte, identity targetidentity.Identity, tool toolindex.Tool, command string) (evidenceStepOutput, error) {
	if len(signatureRaw) == 0 || len(signatureRaw) > dieToolOutputLimit || !utf8.Valid(signatureRaw) {
		return evidenceStepOutput{}, errors.New("DiE signature output is empty, oversized, or non-UTF-8")
	}
	if len(entropyRaw) == 0 || len(entropyRaw) > dieToolOutputLimit || !utf8.Valid(entropyRaw) {
		return evidenceStepOutput{}, errors.New("DiE entropy output is empty, oversized, or non-UTF-8")
	}
	var signatures dieSignatureReport
	if err := json.Unmarshal(signatureRaw, &signatures); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("decode DiE signature JSON: %w", err)
	}
	if signatures.Detects == nil {
		return evidenceStepOutput{}, errors.New("DiE signature JSON is missing the detects array")
	}
	var entropy dieEntropyReport
	if err := json.Unmarshal(entropyRaw, &entropy); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("decode DiE entropy JSON: %w", err)
	}
	if entropy.Records == nil || entropy.Status == "" ||
		math.IsNaN(entropy.Total) || math.IsInf(entropy.Total, 0) || entropy.Total < 0 || entropy.Total > 8 {
		return evidenceStepOutput{}, errors.New("DiE entropy JSON is missing a valid status, records array, or total entropy")
	}
	if len(entropy.Records) == 0 || len(entropy.Records) > dieEntropyRecordLimit {
		return evidenceStepOutput{}, fmt.Errorf("DiE entropy record count %d is outside the accepted range 1..%d",
			len(entropy.Records), dieEntropyRecordLimit)
	}
	for i, record := range entropy.Records {
		if math.IsNaN(record.Entropy) || math.IsInf(record.Entropy, 0) || record.Entropy < 0 || record.Entropy > 8 {
			return evidenceStepOutput{}, fmt.Errorf("DiE entropy record %d has an invalid entropy value", i)
		}
	}
	detectionCount := len(signatures.Detects)
	signatureTotal := 0
	fileType := "unknown"
	sample := make([]dieSignatureSample, 0, dieSignatureSampleLimit)
	for _, detection := range signatures.Detects {
		if fileType == "unknown" && strings.TrimSpace(detection.FileType) != "" {
			fileType = detection.FileType
		}
		for _, value := range detection.Values {
			signatureTotal++
			if len(sample) >= dieSignatureSampleLimit {
				continue
			}
			item := dieSignatureSample{
				FileType:       detection.FileType,
				ParentFilePart: truncateEvidenceText(detection.ParentFilePart, 256),
				Offset:         detection.Offset, Size: detection.Size,
				Info:    truncateEvidenceText(value.Info, 256),
				Name:    truncateEvidenceText(value.Name, 256),
				String:  truncateEvidenceText(value.String, 512),
				Type:    truncateEvidenceText(value.Type, 128),
				Version: truncateEvidenceText(value.Version, 128),
			}
			item.Truncated = item.ParentFilePart != detection.ParentFilePart ||
				item.Info != value.Info || item.Name != value.Name ||
				item.String != value.String || item.Type != value.Type || item.Version != value.Version
			sample = append(sample, item)
		}
	}
	signatureHash := sha256.Sum256(signatureRaw)
	entropyHash := sha256.Sum256(entropyRaw)
	combined := make([]byte, 0, len(signatureRaw)+1+len(entropyRaw))
	combined = append(combined, signatureRaw...)
	combined = append(combined, '\n')
	combined = append(combined, entropyRaw...)
	rawHash := sha256.Sum256(combined)
	excerpt := dieSignatureExcerpt{
		Path: identity.Path, SHA256: identity.SHA256, Size: identity.Size, FileType: fileType,
		DetectionCount: detectionCount, SignatureTotal: signatureTotal,
		SignatureSample: sample, SignatureSampleLimit: dieSignatureSampleLimit,
		SignatureSampleLimited: signatureTotal > len(sample),
		EntropyStatus:          entropy.Status, EntropyTotal: entropy.Total,
		EntropyRecords:        entropy.Records,
		SignatureOutputSHA256: hex.EncodeToString(signatureHash[:]),
		EntropyOutputSHA256:   hex.EncodeToString(entropyHash[:]),
		RawOutputSHA256:       hex.EncodeToString(rawHash[:]), RawOutputBytes: len(combined),
		Tool: "die", ToolVersion: tool.Version, ToolSHA256: tool.ExecutableIdentity.SHA256,
		Limitations: []string{
			"DiE signature matches are heuristic indicators and do not prove the actual compiler, packer, or build chain",
			"entropy is a statistical byte-distribution measure and does not by itself prove compression, encryption, or packing",
			fmt.Sprintf("the first %d signature values are retained; the complete signature output is represented by its count and SHA-256, not persisted", dieSignatureSampleLimit),
			"this is a read-only static triage; it does not establish runtime loading, reachability, or program behavior",
		},
	}
	if len(stderr) > 0 {
		stderrHash := sha256.Sum256(stderr)
		excerpt.StderrSHA256 = hex.EncodeToString(stderrHash[:])
		excerpt.StderrExcerpt = truncateEvidenceText(strings.ToValidUTF8(string(stderr), "�"), 4096)
		excerpt.Limitations = append(excerpt.Limitations, "DiE emitted diagnostics on stderr; the bounded diagnostic excerpt and SHA-256 are retained")
	}
	body, err := json.MarshalIndent(excerpt, "", "  ")
	if err != nil {
		return evidenceStepOutput{}, fmt.Errorf("encode DiE Evidence: %w", err)
	}
	if len(body) > evidenceStepOutputLimit {
		return evidenceStepOutput{}, fmt.Errorf("DiE Evidence excerpt exceeds %d bytes", evidenceStepOutputLimit)
	}
	return evidenceStepOutput{
		Raw: body, Command: command, Tool: "die", ToolSHA256: tool.ExecutableIdentity.SHA256,
		ExitCode: 0, Records: detectionCount + signatureTotal + len(entropy.Records),
		Summary:      "DiE compiler/packer signature and entropy triage captured for target SHA-256 " + identity.SHA256,
		EvidenceKind: "packer-triage",
		Notes: fmt.Sprintf("step=die-signature; file_type=%s; detections=%d; signature_total=%d; signature_sampled=%d; entropy_status=%s; entropy_total=%.6f; entropy_records=%d; raw_output_bytes=%d; raw_output_sha256=%s",
			fileType, detectionCount, signatureTotal, len(sample), entropy.Status, entropy.Total, len(entropy.Records),
			len(combined), hex.EncodeToString(rawHash[:])),
		ReproCommand: command,
		Limitations:  append([]string(nil), excerpt.Limitations...),
	}, nil
}
