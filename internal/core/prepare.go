package core

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"reverseresearch/internal/capability"
	"reverseresearch/internal/domainpack"
	"reverseresearch/internal/evidenceplan"
	"reverseresearch/internal/knowledgepack"
	"reverseresearch/internal/playbook"
	"reverseresearch/internal/provision"
	"reverseresearch/internal/router"
	"reverseresearch/internal/sandbox"
	"reverseresearch/internal/targetidentity"
)

var sha256Text = regexp.MustCompile("^[a-fA-F0-9]{64}$")

type PrepareOptions struct {
	Task       string `json:"task"`
	TargetPath string `json:"target_path,omitempty"`
	CaseID     string `json:"case_id,omitempty"`
}

type Preparation struct {
	Task           string                   `json:"task"`
	Route          router.Result            `json:"route"`
	Playbook       *playbook.Playbook       `json:"playbook,omitempty"`
	DomainPack     *domainpack.Pack         `json:"domain_pack,omitempty"`
	KnowledgePacks []knowledgepack.Pack     `json:"knowledge_packs,omitempty"`
	Capability     capability.Status        `json:"capability"`
	Provision      provision.Plan           `json:"provision"`
	Sandbox        sandbox.Plan             `json:"sandbox"`
	TargetIdentity *targetidentity.Identity `json:"target_identity,omitempty"`
	EvidencePlan   *evidenceplan.Plan       `json:"evidence_plan,omitempty"`
}

func (s *Service) Prepare(task string) (Preparation, error) {
	return s.PrepareWithOptions(PrepareOptions{Task: task})
}

// PrepareWithOptions builds a read-only task plan. Optional target identity is
// measured locally; Case evidence is reused only when route and exact artifact
// SHA match and each evidence source is still current.
func (s *Service) PrepareWithOptions(options PrepareOptions) (Preparation, error) {
	task := strings.TrimSpace(options.Task)
	if task == "" {
		return Preparation{}, errors.New("task text is required")
	}
	options.TargetPath = strings.TrimSpace(options.TargetPath)
	options.CaseID = strings.TrimSpace(options.CaseID)

	engine, err := router.Load(filepath.Join(s.root, "config", "routes.json"))
	if err != nil {
		return Preparation{}, err
	}
	routed := engine.Route(task)

	// One ToolIndex snapshot feeds capability, provisioning, sandbox and
	// evidence planning. This avoids independent scans of the same tools.
	index, err := s.ScanTools()
	if err != nil {
		return Preparation{}, err
	}
	manifest, err := provision.LoadManifest(filepath.Join(s.root, "config", "tool-recipes.json"))
	if err != nil {
		return Preparation{}, err
	}
	status, err := capability.New(engine.Routes(), index, manifest).Route(routed.Route.ID)
	if err != nil {
		return Preparation{}, err
	}

	var toolPlan provision.Plan
	if len(routed.Route.Tools) > 0 {
		toolPlan, err = provision.NewPlanner(manifest, index).Plan(routed.Route.Tools)
		if err != nil {
			return Preparation{}, err
		}
	}

	sandboxManager, err := sandbox.New(filepath.Join(s.root, "state"), index)
	if err != nil {
		return Preparation{}, err
	}
	sandboxPlan, err := sandboxManager.Plan(sandbox.PlanRequest{
		Name: "prepare-" + routed.Route.ID, Route: routed.Route.ID,
		Kind: recommendedSandbox(routed.Route.ID),
	})
	if err != nil {
		return Preparation{}, err
	}

	var selected *playbook.Playbook
	if value, ok, err := s.PlaybookForRoute(routed.Route.ID); err != nil {
		return Preparation{}, err
	} else if ok {
		valueCopy := value
		selected = &valueCopy
	}

	domainRegistry, err := domainpack.Load(s.root, filepath.Join(s.root, "config", "domain-packs.json"))
	if err != nil {
		return Preparation{}, err
	}
	var selectedPack *domainpack.Pack
	if value, ok := domainRegistry.ForRoute(routed.Route.ID); ok {
		valueCopy := value
		selectedPack = &valueCopy
	}

	applicableKnowledge, err := s.KnowledgePacksForRoute(routed.Route.ID)
	if err != nil {
		return Preparation{}, err
	}
	if selectedPack != nil && len(selectedPack.KnowledgePacks) > 0 {
		available := make(map[string]knowledgepack.Pack, len(applicableKnowledge))
		for _, pack := range applicableKnowledge {
			available[pack.ID] = pack
		}
		selectedKnowledge := make([]knowledgepack.Pack, 0, len(selectedPack.KnowledgePacks))
		for _, id := range selectedPack.KnowledgePacks {
			pack, ok := available[id]
			if !ok {
				return Preparation{}, fmt.Errorf("domain pack %s references knowledge pack %q that is not valid for route %s", selectedPack.ID, id, routed.Route.ID)
			}
			selectedKnowledge = append(selectedKnowledge, pack)
		}
		applicableKnowledge = selectedKnowledge
	}

	var identity *targetidentity.Identity
	if options.TargetPath != "" {
		value, err := s.Identify(options.TargetPath)
		if err != nil {
			return Preparation{}, fmt.Errorf("identify prepare target: %w", err)
		}
		identity = &value
	}

	caseBinding, caseEvidence, err := s.prepareCaseEvidence(options.CaseID, routed.Route.ID, identity)
	if err != nil {
		return Preparation{}, err
	}
	routeIDs := make([]string, 0, len(engine.Routes()))
	for _, route := range engine.Routes() {
		routeIDs = append(routeIDs, route.ID)
	}
	evidenceRegistry, err := evidenceplan.Load(filepath.Join(s.root, "config", "evidence-plans.json"), routeIDs)
	if err != nil {
		return Preparation{}, err
	}
	var selectedEvidencePlan *evidenceplan.Plan
	if value, ok := evidenceRegistry.Plan(evidenceplan.Request{
		RouteID: routed.Route.ID, Task: task,
		TargetSHA256: targetSHA(identity), TargetFormat: targetFormat(identity), TargetSize: targetSize(identity),
		Case: caseBinding, Evidence: caseEvidence, Tools: index,
	}); ok {
		selectedEvidencePlan = &value
	}

	return Preparation{
		Task: task, Route: routed, Playbook: selected, DomainPack: selectedPack,
		KnowledgePacks: applicableKnowledge, Capability: status, Provision: toolPlan,
		Sandbox: sandboxPlan, TargetIdentity: identity, EvidencePlan: selectedEvidencePlan,
	}, nil
}

func (s *Service) prepareCaseEvidence(caseID, routeID string, identity *targetidentity.Identity) (evidenceplan.CaseBinding, []evidenceplan.EvidenceRecord, error) {
	binding := evidenceplan.CaseBinding{ID: caseID, Status: "not_requested"}
	if caseID == "" {
		return binding, nil, nil
	}
	value, revision, err := s.cases.Snapshot(caseID)
	if err != nil {
		return evidenceplan.CaseBinding{}, nil, err
	}
	binding.Revision = revision
	if strings.TrimSpace(value.Route) == "" || strings.TrimSpace(value.Route) != routeID {
		binding.Status = "route_mismatch"
		binding.Reason = fmt.Sprintf("Case route %q does not match prepared route %q; evidence is not reused", value.Route, routeID)
		return binding, nil, nil
	}
	if identity == nil {
		binding.Status = "target_path_required"
		binding.Reason = "supply target_path so the current file SHA-256 can be matched to the Case artifact"
		return binding, nil, nil
	}

	boundArtifactCount := 0
	boundArtifactSHA := ""
	for _, artifact := range value.Artifacts {
		rawSHA := strings.TrimSpace(artifact.SHA256)
		if rawSHA == "" {
			continue
		}
		sha := strings.ToLower(rawSHA)
		if !sha256Text.MatchString(sha) {
			binding.Status = "artifact_binding_required"
			binding.Reason = "Case contains an artifact with an invalid SHA-256 binding; evidence is not reused"
			return binding, nil, nil
		}
		boundArtifactCount++
		boundArtifactSHA = sha
	}
	if boundArtifactCount != 1 {
		binding.Status = "artifact_binding_required"
		binding.Reason = "Case evidence reuse requires exactly one SHA-256-bound target artifact; split multi-target work into separate Cases"
		return binding, nil, nil
	}
	if boundArtifactSHA != strings.ToLower(identity.SHA256) {
		binding.Status = "target_mismatch"
		binding.Reason = "the current target SHA-256 does not match the Case artifact; evidence is not reused"
		return binding, nil, nil
	}

	verification, err := s.cases.Verify(caseID)
	if err != nil {
		return evidenceplan.CaseBinding{}, nil, err
	}
	if verification.CaseSHA256 != revision {
		binding.Status = "case_changed"
		binding.Reason = "Case changed during evidence verification; rerun task_prepare before reusing evidence"
		return binding, nil, nil
	}
	binding.Status = "verified"
	binding.VerificationValid = verification.Valid
	binding.Reason = "Case route and target SHA-256 match; source-bound evidence was checked for currentness"
	if !verification.Valid {
		binding.Reason += "; unrelated or individual verification issues remain visible per evidence item"
	}
	issues := make(map[string]bool, len(verification.Issues))
	for _, issue := range verification.Issues {
		if issue.ObjectID != "" {
			issues[issue.ObjectID] = true
		}
	}
	evidence := make([]evidenceplan.EvidenceRecord, 0, len(value.Evidence))
	for _, item := range value.Evidence {
		bound := strings.TrimSpace(item.SourcePath) != "" && sha256Text.MatchString(strings.TrimSpace(item.SourceSHA256))
		evidence = append(evidence, evidenceplan.EvidenceRecord{
			ID: item.ID, Kind: item.Kind, Confidence: item.Confidence, Authority: item.Authority,
			Coverage: item.Coverage, SourceBound: bound, SourceCurrent: bound && !issues[item.ID],
		})
	}
	return binding, evidence, nil
}

func targetSHA(identity *targetidentity.Identity) string {
	if identity == nil {
		return ""
	}
	return identity.SHA256
}

func targetFormat(identity *targetidentity.Identity) string {
	if identity == nil {
		return ""
	}
	return identity.Format
}

func targetSize(identity *targetidentity.Identity) int64 {
	if identity == nil {
		return 0
	}
	return identity.Size
}

func recommendedSandbox(routeID string) sandbox.Kind {
	switch routeID {
	case "pwn-exploit", "ctf-sandbox", "pentest-network", "firmware-iot":
		return sandbox.KindWSL
	default:
		return sandbox.KindFilesystem
	}
}
