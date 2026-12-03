package evidenceplan

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"reverseresearch/internal/toolindex"
)

type Config struct {
	Version  int       `json:"version"`
	Profiles []Profile `json:"profiles"`
}

type Profile struct {
	ID           string        `json:"id"`
	RouteID      string        `json:"route_id"`
	Description  string        `json:"description"`
	Requirements []Requirement `json:"requirements"`
	Stages       []Stage       `json:"stages"`
}

type Requirement struct {
	ID                string   `json:"id"`
	Kind              string   `json:"kind"`
	Description       string   `json:"description"`
	StageID           string   `json:"stage_id"`
	MinimumConfidence string   `json:"minimum_confidence"`
	Default           bool     `json:"default,omitempty"`
	Signals           []string `json:"signals,omitempty"`
}

type Stage struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Steps       []Step `json:"steps"`
}

type Step struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Tools       []string `json:"tools,omitempty"`
	Commands    []string `json:"commands,omitempty"`
	Produces    []string `json:"produces"`
	BuiltIn     bool     `json:"built_in,omitempty"`
	Optional    bool     `json:"optional,omitempty"`
}

type Registry struct {
	byRoute map[string]Profile
}

type EvidenceRecord struct {
	ID            string
	Kind          string
	Confidence    string
	Authority     string
	Coverage      string
	SourceBound   bool
	SourceCurrent bool
}

type CaseBinding struct {
	ID                string `json:"case_id,omitempty"`
	Status            string `json:"status"`
	Revision          string `json:"revision,omitempty"`
	Reason            string `json:"reason,omitempty"`
	VerificationValid bool   `json:"verification_valid,omitempty"`
}

type Request struct {
	RouteID      string
	Task         string
	TargetSHA256 string
	TargetFormat string
	TargetSize   int64
	Case         CaseBinding
	Evidence     []EvidenceRecord
	Tools        toolindex.Index
}

type ToolStatus struct {
	Name             string `json:"name"`
	Available        bool   `json:"available"`
	HealthStatus     string `json:"health_status,omitempty"`
	Version          string `json:"version,omitempty"`
	ExecutableSHA256 string `json:"executable_sha256,omitempty"`
}

type StepResult struct {
	ID           string       `json:"id"`
	Description  string       `json:"description"`
	Tools        []ToolStatus `json:"tools,omitempty"`
	Commands     []string     `json:"commands,omitempty"`
	Produces     []string     `json:"produces"`
	Ready        bool         `json:"ready"`
	Optional     bool         `json:"optional,omitempty"`
	MissingTools []string     `json:"missing_tools,omitempty"`
}

type StageResult struct {
	ID          string       `json:"id"`
	Title       string       `json:"title"`
	Description string       `json:"description"`
	Ready       bool         `json:"ready"`
	Steps       []StepResult `json:"steps"`
}

type RequirementResult struct {
	ID                string   `json:"id"`
	Kind              string   `json:"kind"`
	Description       string   `json:"description"`
	MinimumConfidence string   `json:"minimum_confidence"`
	Status            string   `json:"status"`
	Satisfied         bool     `json:"satisfied"`
	Durable           bool     `json:"durable"`
	EvidenceIDs       []string `json:"evidence_ids,omitempty"`
	Reason            string   `json:"reason,omitempty"`
}

type Escalation struct {
	StageID             string   `json:"stage_id"`
	Ready               bool     `json:"ready"`
	MissingRequirements []string `json:"missing_requirements"`
	Reason              string   `json:"reason"`
}

type Plan struct {
	ProfileID           string              `json:"profile_id"`
	RouteID             string              `json:"route_id"`
	Mode                string              `json:"mode"`
	NextStage           string              `json:"next_stage,omitempty"`
	NextStepIDs         []string            `json:"next_step_ids,omitempty"`
	Reason              string              `json:"reason"`
	TargetSHA256        string              `json:"target_sha256,omitempty"`
	TargetFormat        string              `json:"target_format,omitempty"`
	TargetSize          int64               `json:"target_size,omitempty"`
	Case                CaseBinding         `json:"case"`
	CoveragePercent     int                 `json:"coverage_percent"`
	Requirements        []RequirementResult `json:"requirements"`
	MissingRequirements []string            `json:"missing_requirements,omitempty"`
	Stages              []StageResult       `json:"stages"`
	Escalations         []Escalation        `json:"escalations,omitempty"`
}

func Load(path string, validRoutes []string) (*Registry, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read evidence plans: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(body, &cfg); err != nil {
		return nil, fmt.Errorf("decode evidence plans: %w", err)
	}
	if cfg.Version <= 0 || len(cfg.Profiles) == 0 {
		return nil, errors.New("evidence plan version and profiles are required")
	}
	valid := make(map[string]bool, len(validRoutes))
	for _, route := range validRoutes {
		valid[strings.TrimSpace(route)] = true
	}
	registry := &Registry{byRoute: make(map[string]Profile, len(cfg.Profiles))}
	for _, profile := range cfg.Profiles {
		profile.ID = strings.TrimSpace(profile.ID)
		profile.RouteID = strings.TrimSpace(profile.RouteID)
		if profile.ID == "" || profile.RouteID == "" || strings.TrimSpace(profile.Description) == "" {
			return nil, errors.New("evidence profile id, route_id, and description are required")
		}
		if !valid[profile.RouteID] {
			return nil, fmt.Errorf("evidence profile %s references unknown route %q", profile.ID, profile.RouteID)
		}
		if _, exists := registry.byRoute[profile.RouteID]; exists {
			return nil, fmt.Errorf("duplicate evidence profile for route %q", profile.RouteID)
		}
		if len(profile.Requirements) == 0 || len(profile.Stages) == 0 {
			return nil, fmt.Errorf("evidence profile %s requires requirements and stages", profile.ID)
		}
		requirements := make(map[string]Requirement, len(profile.Requirements))
		for _, requirement := range profile.Requirements {
			requirement.ID = strings.TrimSpace(requirement.ID)
			requirement.Kind = strings.TrimSpace(requirement.Kind)
			requirement.StageID = strings.TrimSpace(requirement.StageID)
			requirement.MinimumConfidence = normalizeConfidence(requirement.MinimumConfidence)
			if requirement.ID == "" || requirement.Kind == "" || requirement.StageID == "" || strings.TrimSpace(requirement.Description) == "" {
				return nil, fmt.Errorf("profile %s has an incomplete evidence requirement", profile.ID)
			}
			if !validConfidence(requirement.MinimumConfidence) {
				return nil, fmt.Errorf("profile %s requirement %s has invalid minimum_confidence %q", profile.ID, requirement.ID, requirement.MinimumConfidence)
			}
			if _, exists := requirements[requirement.ID]; exists {
				return nil, fmt.Errorf("profile %s has duplicate requirement %q", profile.ID, requirement.ID)
			}
			if !requirement.Default && len(requirement.Signals) == 0 {
				return nil, fmt.Errorf("profile %s requirement %s must be default or have request signals", profile.ID, requirement.ID)
			}
			requirements[requirement.ID] = requirement
		}
		stageIDs := make(map[string]bool, len(profile.Stages))
		produced := make(map[string]bool, len(requirements))
		producedByStage := make(map[string]map[string]bool, len(profile.Stages))
		for _, stage := range profile.Stages {
			stage.ID = strings.TrimSpace(stage.ID)
			if stage.ID == "" || strings.TrimSpace(stage.Title) == "" || strings.TrimSpace(stage.Description) == "" || len(stage.Steps) == 0 {
				return nil, fmt.Errorf("profile %s has an incomplete stage", profile.ID)
			}
			if stageIDs[stage.ID] {
				return nil, fmt.Errorf("profile %s has duplicate stage %q", profile.ID, stage.ID)
			}
			stageIDs[stage.ID] = true
			stageProduced := make(map[string]bool, len(requirements))
			stepIDs := map[string]bool{}
			for _, step := range stage.Steps {
				if strings.TrimSpace(step.ID) == "" || strings.TrimSpace(step.Description) == "" || len(step.Produces) == 0 {
					return nil, fmt.Errorf("profile %s stage %s has an incomplete step", profile.ID, stage.ID)
				}
				if stepIDs[step.ID] {
					return nil, fmt.Errorf("profile %s stage %s has duplicate step %q", profile.ID, stage.ID, step.ID)
				}
				stepIDs[step.ID] = true
				if !step.BuiltIn && len(step.Tools) == 0 {
					return nil, fmt.Errorf("profile %s step %s needs tools or built_in=true", profile.ID, step.ID)
				}
				for _, tool := range step.Tools {
					if strings.TrimSpace(tool) == "" {
						return nil, fmt.Errorf("profile %s step %s has an empty tool", profile.ID, step.ID)
					}
				}
				for _, requirementID := range step.Produces {
					if _, ok := requirements[requirementID]; !ok {
						return nil, fmt.Errorf("profile %s step %s produces unknown requirement %q", profile.ID, step.ID, requirementID)
					}
					produced[requirementID] = true
					stageProduced[requirementID] = true
				}
			}
			producedByStage[stage.ID] = stageProduced
		}
		for id, requirement := range requirements {
			if !stageIDs[requirement.StageID] || !produced[id] {
				return nil, fmt.Errorf("profile %s requirement %s has no producing stage/step", profile.ID, id)
			}
			if !producedByStage[requirement.StageID][id] {
				return nil, fmt.Errorf("profile %s requirement %s declares stage %s without a producer", profile.ID, id, requirement.StageID)
			}
		}
		registry.byRoute[profile.RouteID] = profile
	}
	return registry, nil
}

func (r *Registry) Plan(request Request) (Plan, bool) {
	profile, ok := r.byRoute[strings.TrimSpace(request.RouteID)]
	if !ok {
		return Plan{}, false
	}
	selected := make([]Requirement, 0, len(profile.Requirements))
	for _, requirement := range profile.Requirements {
		if requirement.Default || matchesAny(request.Task, requirement.Signals) {
			selected = append(selected, requirement)
		}
	}
	if len(selected) == 0 {
		return Plan{}, false
	}
	targetSHA256 := strings.ToLower(strings.TrimSpace(request.TargetSHA256))
	if !isSHA256(targetSHA256) {
		targetSHA256 = ""
	}
	result := Plan{
		ProfileID: profile.ID, RouteID: profile.RouteID, Mode: "blocked",
		TargetSHA256: targetSHA256,
		TargetFormat: strings.TrimSpace(request.TargetFormat), TargetSize: request.TargetSize,
		Case: request.Case, Requirements: make([]RequirementResult, 0, len(selected)),
		Stages: make([]StageResult, 0, len(profile.Stages)), Escalations: []Escalation{},
	}
	if result.Case.Status == "" {
		result.Case.Status = "not_requested"
	}
	if result.Case.Status == "verified" && result.TargetSHA256 == "" {
		result.Case.Status = "target_identity_required"
		result.Case.Reason = "a valid target SHA-256 is required before Case evidence can be reused"
	}
	covered := 0
	for _, requirement := range selected {
		status := RequirementResult{
			ID: requirement.ID, Kind: requirement.Kind, Description: requirement.Description,
			MinimumConfidence: requirement.MinimumConfidence, Status: "missing",
			Reason: "no matching durable Case evidence was supplied",
		}
		if requirement.ID == "target-identity" && result.TargetSHA256 != "" {
			status.Status, status.Satisfied = "measured", true
			status.Reason = "target_identify measured this identity during task_prepare; persist it as a Case artifact for durable reuse"
		}
		if result.Case.Status == "verified" && result.TargetSHA256 != "" {
			for _, evidence := range request.Evidence {
				if !strings.EqualFold(strings.TrimSpace(evidence.Kind), requirement.Kind) {
					continue
				}
				evidenceStatus, evidenceReason := assessEvidence(evidence, requirement.MinimumConfidence)
				if evidenceStatus == "covered" {
					status.Status, status.Satisfied, status.Durable = "covered", true, true
					status.EvidenceIDs = append(status.EvidenceIDs, evidence.ID)
					status.Reason = "current, source-bound Case evidence meets the requirement"
					break
				}
				if status.Status == "missing" {
					status.Status, status.Reason = evidenceStatus, evidenceReason
				}
				if evidence.ID != "" {
					status.EvidenceIDs = append(status.EvidenceIDs, evidence.ID)
				}
			}
		}
		sort.Strings(status.EvidenceIDs)
		if status.Satisfied {
			covered++
		} else {
			result.MissingRequirements = append(result.MissingRequirements, requirement.ID)
		}
		result.Requirements = append(result.Requirements, status)
	}
	result.CoveragePercent = covered * 100 / len(selected)

	missing := make(map[string]bool, len(result.MissingRequirements))
	for _, id := range result.MissingRequirements {
		missing[id] = true
	}
	for _, stage := range profile.Stages {
		stageResult := StageResult{
			ID: stage.ID, Title: stage.Title, Description: stage.Description,
			Steps: make([]StepResult, 0, len(stage.Steps)),
		}
		for _, step := range stage.Steps {
			stepResult := StepResult{
				ID: step.ID, Description: step.Description, Commands: append([]string(nil), step.Commands...),
				Produces: append([]string(nil), step.Produces...), Ready: step.BuiltIn, Optional: step.Optional,
			}
			if step.BuiltIn {
				stepResult.Ready = true
			}
			for _, name := range step.Tools {
				tool, exists := request.Tools.ByName(strings.ToLower(strings.TrimSpace(name)))
				verified := exists && tool.Available && tool.HealthStatus == "identity-verified"
				toolStatus := ToolStatus{Name: name, Available: verified}
				if exists {
					toolStatus.HealthStatus = tool.HealthStatus
					toolStatus.Version = tool.Version
					toolStatus.ExecutableSHA256 = tool.ExecutableIdentity.SHA256
				}
				stepResult.Tools = append(stepResult.Tools, toolStatus)
				if !verified {
					stepResult.MissingTools = append(stepResult.MissingTools, name)
				}
			}
			if len(step.Tools) > 0 {
				stepResult.Ready = len(stepResult.MissingTools) == 0
			}
			if stepResult.Ready {
				stageResult.Ready = true
			}
			stageResult.Steps = append(stageResult.Steps, stepResult)
		}
		result.Stages = append(result.Stages, stageResult)
	}
	if len(result.MissingRequirements) == 0 {
		result.Mode = "complete"
		result.Reason = "all selected evidence requirements are satisfied; stop without running additional stages"
		return result, true
	}
	for _, stage := range result.Stages {
		stepIDs := make([]string, 0)
		producedMissing := make(map[string]bool)
		for _, step := range stage.Steps {
			if !step.Ready {
				continue
			}
			for _, id := range step.Produces {
				if missing[id] {
					stepIDs = append(stepIDs, step.ID)
					producedMissing[id] = true
				}
			}
		}
		if len(producedMissing) > 0 {
			result.NextStage = stage.ID
			result.NextStepIDs = uniqueSorted(stepIDs)
			if stage.ID == profile.Stages[0].ID {
				result.Mode = "fast_first"
				result.Reason = "run only these available read-only first-pass steps, record their evidence, then call task_prepare again; do not run later stages speculatively"
			} else {
				result.Mode = "core_escalation"
				result.Reason = "the remaining requested evidence is not covered by an earlier available stage; run only the listed escalation steps"
			}
			break
		}
	}
	if result.NextStage == "" {
		result.Mode = "blocked"
		result.Reason = "no configured producer is currently identity-verified for the remaining evidence; do not guess paths or install tools automatically"
	}
	for _, stage := range result.Stages {
		if stage.ID == result.NextStage || !stage.Ready {
			continue
		}
		stageMissing := []string{}
		for _, step := range stage.Steps {
			if !step.Ready {
				continue
			}
			for _, id := range step.Produces {
				if missing[id] {
					stageMissing = append(stageMissing, id)
				}
			}
		}
		stageMissing = uniqueSorted(stageMissing)
		if len(stageMissing) > 0 {
			result.Escalations = append(result.Escalations, Escalation{
				StageID: stage.ID, Ready: true, MissingRequirements: stageMissing,
				Reason: "consider this stage only if an earlier stage cannot satisfy the named requirements",
			})
		}
	}
	sort.Strings(result.MissingRequirements)
	return result, true
}

func isSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func assessEvidence(evidence EvidenceRecord, minimumConfidence string) (string, string) {
	if !evidence.SourceBound {
		return "unbound", "evidence has no immutable source path/SHA-256 binding"
	}
	if !evidence.SourceCurrent {
		return "stale", "evidence source is unavailable, changed, or failed Case verification"
	}
	if confidenceRank(evidence.Confidence) < confidenceRank(minimumConfidence) {
		return "insufficient_confidence", "evidence confidence is below the requirement minimum"
	}
	authority := strings.ToLower(strings.TrimSpace(evidence.Authority))
	if authority == "" || authority == "unspecified" || authority == "analyst-reasoning" {
		return "insufficient_authority", "evidence authority is not independently bound"
	}
	if strings.ToLower(strings.TrimSpace(evidence.Coverage)) != "complete" {
		return "partial", "evidence coverage is not marked complete"
	}
	return "covered", ""
}

func matchesAny(task string, signals []string) bool {
	task = strings.ToLower(strings.TrimSpace(task))
	for _, signal := range signals {
		signal = strings.ToLower(strings.TrimSpace(signal))
		if signal != "" && strings.Contains(task, signal) {
			return true
		}
	}
	return false
}

func normalizeConfidence(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func validConfidence(value string) bool {
	switch value {
	case "observed", "derived", "inferred", "unverified":
		return true
	default:
		return false
	}
}

func confidenceRank(value string) int {
	switch normalizeConfidence(value) {
	case "observed":
		return 4
	case "derived":
		return 3
	case "inferred":
		return 2
	case "unverified":
		return 1
	default:
		return 0
	}
}

func uniqueSorted(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}
