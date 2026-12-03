package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"reverseresearch/internal/appinspect"
	"reverseresearch/internal/casebook"
	"reverseresearch/internal/evidenceplan"
	"reverseresearch/internal/targetidentity"
	"reverseresearch/internal/toolindex"
	"reverseresearch/internal/toolprocess"
)

const (
	evidenceStepTimeout       = 90 * time.Second
	evidenceStepOutputLimit   = 1 << 20
	evidenceStepDiagnosticMax = 64 << 10
	maxGoMetadataPages        = 16
	goMetadataPageSize        = 50
)

type EvidenceStepExecution struct {
	StepID       string `json:"step_id"`
	Status       string `json:"status"`
	Tool         string `json:"tool,omitempty"`
	ToolSHA256   string `json:"tool_sha256,omitempty"`
	Command      string `json:"command"`
	ExitCode     int    `json:"exit_code"`
	OutputBytes  int    `json:"output_bytes"`
	OutputSHA256 string `json:"output_sha256"`
	EvidenceID   string `json:"evidence_id"`
	Pages        int    `json:"pages,omitempty"`
	Records      int    `json:"records,omitempty"`
}

type EvidenceExecution struct {
	CaseID           string                   `json:"case_id"`
	TargetIdentity   *targetidentity.Identity `json:"target_identity,omitempty"`
	InitialPlan      *evidenceplan.Plan       `json:"initial_plan,omitempty"`
	Steps            []EvidenceStepExecution  `json:"steps"`
	Evidence         []casebook.Evidence      `json:"evidence"`
	Preparation      Preparation              `json:"preparation"`
	PlanRefreshError string                   `json:"plan_refresh_error,omitempty"`
}

type evidenceStepOutput struct {
	Raw          []byte
	Command      string
	Tool         string
	ToolSHA256   string
	ExitCode     int
	Pages        int
	Records      int
	Summary      string
	EvidenceKind string
	Notes        string
	Limitations  []string
	ReproCommand string
}

type goMetadataEvidenceExcerpt struct {
	Path                string                      `json:"path"`
	SHA256              string                      `json:"sha256"`
	Format              string                      `json:"format"`
	BuildInfoAvailable  bool                        `json:"build_info_available"`
	GoVersion           *string                     `json:"go_version,omitempty"`
	TotalRecords        int                         `json:"total_records"`
	UnparsedRecords     int                         `json:"unparsed_records"`
	GrammarComplete     bool                        `json:"grammar_complete"`
	TextSummaryComplete bool                        `json:"text_summary_complete"`
	CoverageComplete    bool                        `json:"coverage_complete"`
	Pages               int                         `json:"pages"`
	Records             []appinspect.GoModuleRecord `json:"records"`
	Limitations         []string                    `json:"limitations"`
}

// ExecuteEvidencePlan runs only the exact ready step IDs returned by
// task_prepare. Only identity-verified tools and built-in read-only appinspect
// producers are admitted; unknown steps fail closed before any process starts.
// A Case must already bind exactly one matching target.
func (s *Service) ExecuteEvidencePlan(ctx context.Context, options PrepareOptions) (EvidenceExecution, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	options.Task = strings.TrimSpace(options.Task)
	options.TargetPath = strings.TrimSpace(options.TargetPath)
	options.CaseID = strings.TrimSpace(options.CaseID)
	if options.Task == "" || options.TargetPath == "" || options.CaseID == "" {
		return EvidenceExecution{}, errors.New("task_execute requires task text, target_path, and case_id")
	}

	prepared, err := s.PrepareWithOptions(options)
	if err != nil {
		return EvidenceExecution{}, err
	}
	if prepared.TargetIdentity == nil || prepared.EvidencePlan == nil {
		return EvidenceExecution{}, errors.New("task_execute requires a target identity and configured EvidencePlan")
	}
	identity := *prepared.TargetIdentity
	plan := *prepared.EvidencePlan
	result := EvidenceExecution{
		CaseID: options.CaseID, TargetIdentity: &identity, InitialPlan: &plan,
		Steps: []EvidenceStepExecution{}, Evidence: []casebook.Evidence{}, Preparation: prepared,
	}
	if plan.Case.ID != options.CaseID || plan.Case.Status != "verified" || plan.Case.Revision == "" {
		return result, fmt.Errorf("task_execute requires a verified Case with exactly one matching SHA-256 target artifact (Case status: %s)", plan.Case.Status)
	}
	if !isEvidenceSHA256(plan.TargetSHA256) || !strings.EqualFold(plan.TargetSHA256, identity.SHA256) {
		return result, errors.New("EvidencePlan target SHA-256 does not match the freshly measured target")
	}
	caseRevision, err := verifyEvidenceExecutionCase(s, options.CaseID, plan.RouteID, identity, plan.Case.Revision)
	if err != nil {
		return result, err
	}
	if plan.Mode == "complete" {
		return result, nil
	}
	steps, err := resolveExecutableEvidenceSteps(plan)
	if err != nil {
		return result, err
	}

	var index toolindex.Index
	needsToolIndex := false
	for _, step := range steps {
		if step.ID == "go-build-metadata" || step.ID == "radare2-inventory" || step.ID == "die-signature" {
			needsToolIndex = true
			break
		}
	}
	if needsToolIndex {
		index, err = s.ScanTools()
		if err != nil {
			return result, fmt.Errorf("refresh ToolIndex before evidence execution: %w", err)
		}
	}

	for _, step := range steps {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		current, err := s.IdentifyContext(ctx, identity.Path)
		if err != nil {
			return result, fmt.Errorf("revalidate target before step %s: %w", step.ID, err)
		}
		if current.SHA256 != identity.SHA256 || current.Size != identity.Size {
			return result, fmt.Errorf("target identity changed before step %s; no evidence was committed", step.ID)
		}

		output, err := s.executeEvidenceStep(ctx, step, identity, index)
		if err != nil {
			return result, fmt.Errorf("execute EvidencePlan step %s: %w", step.ID, err)
		}
		if len(output.Raw) == 0 || len(output.Raw) > evidenceStepOutputLimit || !utf8.Valid(output.Raw) {
			return result, fmt.Errorf("step %s returned empty, oversized, or non-UTF-8 output; no evidence was committed", step.ID)
		}

		after, err := s.IdentifyContext(ctx, identity.Path)
		if err != nil {
			return result, fmt.Errorf("revalidate target after step %s: %w", step.ID, err)
		}
		if after.SHA256 != identity.SHA256 || after.Size != identity.Size {
			return result, fmt.Errorf("target identity changed during step %s; output was not persisted", step.ID)
		}
		caseRevision, err = verifyEvidenceExecutionCase(s, options.CaseID, plan.RouteID, identity, caseRevision)
		if err != nil {
			return result, err
		}

		excerpt := strings.TrimSpace(string(output.Raw))
		excerptBytes := []byte(excerpt)
		outputHash := sha256.Sum256(excerptBytes)
		evidence, err := s.cases.AddEvidenceAtRevision(options.CaseID, caseRevision, identity.SHA256, casebook.EvidenceRequest{
			Summary:      output.Summary,
			Kind:         output.EvidenceKind,
			Notes:        output.Notes,
			ObservedAt:   time.Now().UTC().Format(time.RFC3339Nano),
			ReproCommand: output.ReproCommand,
			RawExcerpt:   excerpt,
			SourcePath:   identity.Path,
			Confidence:   "observed",
			Authority:    "original-files",
			Coverage:     "complete",
			Limitations:  output.Limitations,
		})
		if err != nil {
			return result, fmt.Errorf("persist step %s Evidence: %w", step.ID, err)
		}
		result.Evidence = append(result.Evidence, evidence)
		result.Steps = append(result.Steps, EvidenceStepExecution{
			StepID: step.ID, Status: "completed", Tool: output.Tool, ToolSHA256: output.ToolSHA256,
			Command: output.Command, ExitCode: output.ExitCode, OutputBytes: len(excerptBytes),
			OutputSHA256: hex.EncodeToString(outputHash[:]), EvidenceID: evidence.ID,
			Pages: output.Pages, Records: output.Records,
		})
		caseRevision, err = verifyEvidenceExecutionCase(s, options.CaseID, plan.RouteID, identity, "")
		if err != nil {
			return result, err
		}
	}

	refreshed, refreshErr := s.PrepareWithOptions(options)
	if refreshErr != nil {
		result.PlanRefreshError = refreshErr.Error()
		return result, nil
	}
	result.Preparation = refreshed
	if refreshed.TargetIdentity == nil || refreshed.TargetIdentity.SHA256 != identity.SHA256 {
		result.PlanRefreshError = "target identity changed before the refreshed EvidencePlan was produced"
		return result, nil
	}
	if refreshed.EvidencePlan == nil {
		result.PlanRefreshError = "the refreshed task_prepare response did not include an EvidencePlan"
		return result, nil
	}
	if refreshed.EvidencePlan.Mode != "complete" {
		result.PlanRefreshError = "Evidence was persisted, but requirements remain: " + strings.Join(refreshed.EvidencePlan.MissingRequirements, ", ")
	}
	return result, nil
}

func resolveExecutableEvidenceSteps(plan evidenceplan.Plan) ([]evidenceplan.StepResult, error) {
	if plan.Mode != "fast_first" && plan.Mode != "core_escalation" {
		return nil, fmt.Errorf("EvidencePlan mode %q does not authorize step execution", plan.Mode)
	}
	if strings.TrimSpace(plan.NextStage) == "" || len(plan.NextStepIDs) == 0 {
		return nil, errors.New("EvidencePlan has no authorized NextStepIDs")
	}
	var stage *evidenceplan.StageResult
	for i := range plan.Stages {
		if plan.Stages[i].ID == plan.NextStage {
			stage = &plan.Stages[i]
			break
		}
	}
	if stage == nil {
		return nil, fmt.Errorf("EvidencePlan next stage %q is not present in its stage list", plan.NextStage)
	}
	missing := make(map[string]bool, len(plan.MissingRequirements))
	for _, id := range plan.MissingRequirements {
		missing[id] = true
	}
	seen := make(map[string]bool, len(plan.NextStepIDs))
	resolved := make([]evidenceplan.StepResult, 0, len(plan.NextStepIDs))
	for _, id := range plan.NextStepIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return nil, fmt.Errorf("EvidencePlan contains an empty or duplicate NextStepID %q", id)
		}
		seen[id] = true
		var selected *evidenceplan.StepResult
		for i := range stage.Steps {
			if stage.Steps[i].ID == id {
				selected = &stage.Steps[i]
				break
			}
		}
		if selected == nil {
			return nil, fmt.Errorf("NextStepID %q is not present in stage %q", id, plan.NextStage)
		}
		if !selected.Ready {
			return nil, fmt.Errorf("NextStepID %q is not ready", id)
		}
		producesMissing := false
		for _, requirementID := range selected.Produces {
			if missing[requirementID] {
				producesMissing = true
				break
			}
		}
		if !producesMissing {
			return nil, fmt.Errorf("NextStepID %q does not produce a currently missing requirement", id)
		}
		switch id {
		case "go-build-metadata":
			verified := false
			for _, tool := range selected.Tools {
				if strings.EqualFold(tool.Name, "go") && tool.Available &&
					tool.HealthStatus == "identity-verified" && isEvidenceSHA256(tool.ExecutableSHA256) {
					verified = true
				}
			}
			if !verified {
				return nil, errors.New("go-build-metadata requires an identity-verified Go CLI in the planned ToolIndex snapshot")
			}
		case "go-metadata-core":
			if len(selected.Tools) != 0 {
				return nil, errors.New("go-metadata-core must remain a built-in step without external tool requirements")
			}
		case "asar-inventory":
			if len(selected.Tools) != 0 {
				return nil, errors.New("asar-inventory must remain a built-in appinspect step without external tool requirements")
			}
		case "javascript-ast":
			if len(selected.Tools) != 0 {
				return nil, errors.New("javascript-ast must remain a built-in appinspect step without external tool requirements")
			}
		case "radare2-inventory":
			verified := false
			for _, tool := range selected.Tools {
				if strings.EqualFold(tool.Name, "radare2") && tool.Available &&
					tool.HealthStatus == "identity-verified" && isEvidenceSHA256(tool.ExecutableSHA256) {
					verified = true
				}
			}
			if !verified {
				return nil, errors.New("radare2-inventory requires an identity-verified radare2 executable in the planned ToolIndex snapshot")
			}
		case "die-signature":
			verified := false
			for _, tool := range selected.Tools {
				if strings.EqualFold(tool.Name, "die") && tool.Available &&
					tool.HealthStatus == "identity-verified" && isEvidenceSHA256(tool.ExecutableSHA256) {
					verified = true
				}
			}
			if !verified {
				return nil, errors.New("die-signature requires an identity-verified DiE executable in the planned ToolIndex snapshot")
			}
		default:
			return nil, fmt.Errorf("executor does not support NextStepID %q; no steps were started", id)
		}
		resolved = append(resolved, *selected)
	}
	return resolved, nil
}

func (s *Service) executeEvidenceStep(ctx context.Context, step evidenceplan.StepResult, identity targetidentity.Identity, index toolindex.Index) (evidenceStepOutput, error) {
	switch step.ID {
	case "go-build-metadata":
		return executeGoBuildMetadata(ctx, s.root, identity, step, index)
	case "go-metadata-core":
		return s.executeGoMetadataCore(identity)
	case "radare2-inventory":
		return executeRadare2Inventory(ctx, s.root, identity, step, index)
	case "asar-inventory":
		return executeASARInventory(ctx, s, identity)
	case "javascript-ast":
		return executeJavaScriptAST(ctx, s, identity)
	case "die-signature":
		return executeDieSignature(ctx, s.root, identity, step, index)
	default:
		return evidenceStepOutput{}, fmt.Errorf("unsupported step %q", step.ID)
	}
}

func executeGoBuildMetadata(ctx context.Context, root string, identity targetidentity.Identity, step evidenceplan.StepResult, index toolindex.Index) (evidenceStepOutput, error) {
	tool, ok := index.ByName("go")
	if !ok || !tool.Available || tool.HealthStatus != "identity-verified" ||
		!isEvidenceSHA256(tool.ExecutableIdentity.SHA256) || tool.Path == "" {
		return evidenceStepOutput{}, errors.New("Go CLI is not currently identity-verified")
	}
	plannedSHA := ""
	for _, status := range step.Tools {
		if strings.EqualFold(status.Name, "go") {
			plannedSHA = strings.ToLower(strings.TrimSpace(status.ExecutableSHA256))
			break
		}
	}
	if plannedSHA == "" || plannedSHA != strings.ToLower(tool.ExecutableIdentity.SHA256) {
		return evidenceStepOutput{}, errors.New("Go CLI identity changed after task_prepare; rerun planning")
	}
	if tool.MutatesTarget || tool.RequiresNetwork || tool.RequiresAdmin {
		return evidenceStepOutput{}, errors.New("Go CLI metadata step is not permitted for a mutating, networked, or elevated tool profile")
	}
	if err := verifyEvidenceExecutable(tool.Path, tool.ExecutableIdentity); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("verify Go CLI before execution: %w", err)
	}
	command := "go version -m " + strconv.Quote(identity.Path)
	bounded, cancel := context.WithTimeout(ctx, evidenceStepTimeout)
	defer cancel()
	run := toolprocess.Run(bounded, tool.Path, []string{"version", "-m", identity.Path},
		evidenceStepOutputLimit, evidenceStepDiagnosticMax, root)
	if bounded.Err() != nil {
		return evidenceStepOutput{}, bounded.Err()
	}
	if err := verifyEvidenceExecutable(tool.Path, tool.ExecutableIdentity); err != nil {
		return evidenceStepOutput{}, fmt.Errorf("verify Go CLI after execution: %w", err)
	}
	if run.Err != nil || run.ExitCode != 0 {
		diagnostic := strings.TrimSpace(string(run.Stderr))
		if len(diagnostic) > 4096 {
			diagnostic = diagnostic[:4096]
		}
		return evidenceStepOutput{}, fmt.Errorf("go version -m exited %d: %s", run.ExitCode, diagnostic)
	}
	if run.Truncated {
		return evidenceStepOutput{}, errors.New("go version -m output exceeded the bounded evidence limit")
	}
	if strings.TrimSpace(string(run.Stdout)) == "" {
		return evidenceStepOutput{}, errors.New("go version -m returned no build metadata")
	}
	return evidenceStepOutput{
		Raw: append([]byte(nil), run.Stdout...), Command: command, Tool: "go",
		ToolSHA256: tool.ExecutableIdentity.SHA256, ExitCode: run.ExitCode,
		Summary: "Go build metadata captured for target SHA-256 " + identity.SHA256, EvidenceKind: "go-build-info",
		Notes: fmt.Sprintf("step=go-build-metadata; tool_version=%s; tool_sha256=%s; exit_code=%d",
			tool.Version, tool.ExecutableIdentity.SHA256, run.ExitCode),
		ReproCommand: command,
		Limitations: []string{
			"embedded Go build metadata is unauthenticated and does not establish runtime behavior or supply-chain integrity",
			"this read-only step inspects the target file and does not execute the target",
		},
	}, nil
}

func (s *Service) executeGoMetadataCore(identity targetidentity.Identity) (evidenceStepOutput, error) {
	offset := 0
	pages := 0
	totalRecords := -1
	var first appinspect.GoMetadataReport
	records := make([]appinspect.GoModuleRecord, 0)
	complete := false
	for pages < maxGoMetadataPages {
		report, err := s.ReadGoMetadata(identity.Path, appinspect.GoMetadataOptions{
			PageOptions: appinspect.PageOptions{Offset: offset, Limit: goMetadataPageSize, ExpectedSHA256: identity.SHA256},
			Part:        "records",
		})
		if err != nil {
			return evidenceStepOutput{}, err
		}
		if report.SHA256 != identity.SHA256 {
			return evidenceStepOutput{}, errors.New("built-in Go parser returned a different target SHA-256")
		}
		if !report.BuildInfoAvailable {
			return evidenceStepOutput{}, fmt.Errorf("built-in Go parser found no recognized build-info header: %s", report.UnavailableReason)
		}
		if pages == 0 {
			first = report
			totalRecords = report.TotalRecords
		} else if report.TotalRecords != totalRecords ||
			report.UnparsedRecords != first.UnparsedRecords ||
			report.GrammarComplete != first.GrammarComplete ||
			report.TextSummaryComplete != first.TextSummaryComplete {
			return evidenceStepOutput{}, errors.New("Go metadata inventory changed between pages")
		}
		records = append(records, report.Records...)
		pages++
		if report.NextOffset == nil {
			complete = true
			break
		}
		if *report.NextOffset <= offset || *report.NextOffset > report.TotalRecords {
			return evidenceStepOutput{}, errors.New("built-in Go parser returned a non-advancing page offset")
		}
		offset = *report.NextOffset
	}
	if !complete {
		return evidenceStepOutput{}, fmt.Errorf("Go metadata inventory exceeded the %d-page execution limit", maxGoMetadataPages)
	}
	if len(records) != totalRecords {
		return evidenceStepOutput{}, fmt.Errorf("Go metadata coverage mismatch: collected %d of %d records", len(records), totalRecords)
	}
	excerpt, err := json.MarshalIndent(goMetadataEvidenceExcerpt{
		Path: identity.Path, SHA256: identity.SHA256, Format: first.Format,
		BuildInfoAvailable: first.BuildInfoAvailable, GoVersion: first.GoVersion,
		TotalRecords: totalRecords, UnparsedRecords: first.UnparsedRecords,
		GrammarComplete: first.GrammarComplete, TextSummaryComplete: first.TextSummaryComplete,
		CoverageComplete: true, Pages: pages, Records: records, Limitations: first.Limitations,
	}, "", "  ")
	if err != nil {
		return evidenceStepOutput{}, err
	}
	if len(excerpt) > evidenceStepOutputLimit {
		return evidenceStepOutput{}, errors.New("built-in Go metadata evidence exceeds the bounded excerpt size")
	}
	command := "ReverseResearch app go-read " + strconv.Quote(identity.Path) +
		" --part records --limit " + strconv.Itoa(goMetadataPageSize)
	return evidenceStepOutput{
		Raw: excerpt, Command: command, Tool: "builtin", ExitCode: 0, Pages: pages, Records: len(records),
		Notes: fmt.Sprintf("step=go-metadata-core; parser=internal/appinspect; pages=%d; records=%d; unparsed_records=%d; grammar_complete=%t; text_summary_complete=%t",
			pages, len(records), first.UnparsedRecords, first.GrammarComplete, first.TextSummaryComplete),
		ReproCommand: command,
		Limitations: append(append([]string(nil), first.Limitations...),
			"embedded Go build metadata is unauthenticated and does not establish runtime behavior or supply-chain integrity",
			"this read-only step inspects the target file and does not execute the target"),
	}, nil
}

func verifyEvidenceExecutable(path string, expected toolindex.ExecutableIdentity) error {
	if !isEvidenceSHA256(expected.SHA256) || expected.Size <= 0 {
		return errors.New("ToolIndex executable identity is incomplete")
	}
	hash, size, err := hashEvidenceFile(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(hash, expected.SHA256) || size != expected.Size {
		return errors.New("executable bytes differ from the ToolIndex identity")
	}
	return nil
}

func hashEvidenceFile(path string) (string, int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 512<<20 {
		return "", 0, errors.New("executable is not a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return "", 0, err
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", 0, err
	}
	after, err := file.Stat()
	if err != nil {
		return "", 0, err
	}
	pathAfter, err := os.Stat(path)
	if err != nil {
		return "", 0, err
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) ||
		!os.SameFile(before, pathAfter) || after.Size() != info.Size() {
		return "", 0, errors.New("executable changed while hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), after.Size(), nil
}

func verifyEvidenceExecutionCase(s *Service, caseID, routeID string, identity targetidentity.Identity, expectedRevision string) (string, error) {
	value, revision, err := s.cases.Snapshot(caseID)
	if err != nil {
		return "", err
	}
	if expectedRevision != "" && revision != expectedRevision {
		return "", errors.New("Case revision changed during evidence execution; stop and re-plan")
	}
	if strings.TrimSpace(value.Route) != routeID {
		return "", fmt.Errorf("Case route %q no longer matches EvidencePlan route %q", value.Route, routeID)
	}
	bound := 0
	boundSHA := ""
	for _, artifact := range value.Artifacts {
		sha := strings.ToLower(strings.TrimSpace(artifact.SHA256))
		if sha == "" {
			continue
		}
		if !isEvidenceSHA256(sha) {
			return "", errors.New("Case contains an invalid SHA-256 artifact binding")
		}
		bound++
		boundSHA = sha
	}
	if bound != 1 || boundSHA != strings.ToLower(identity.SHA256) {
		return "", errors.New("Case no longer contains exactly one matching SHA-256 target artifact")
	}
	return revision, nil
}

func isEvidenceSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func bytesTrimSpace(value []byte) []byte {
	return []byte(strings.TrimSpace(string(value)))
}
