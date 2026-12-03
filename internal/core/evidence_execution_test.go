package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reverseresearch/internal/appinspect"
	"reverseresearch/internal/appinspect/testfixture"
	"reverseresearch/internal/casebook"
	"reverseresearch/internal/evidenceplan"
)

func TestExecuteEvidencePlanPersistsEvidenceAndSupportsFindingPathTrace(t *testing.T) {
	root, _ := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "go-target.exe")
	body, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, body, 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.CreateCase(casebook.CreateRequest{
		Title: "Go evidence execution integration", Route: "pe-static",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AddCaseArtifact(value.ID, casebook.ArtifactRequest{
		Kind: "binary", Identity: identity.ID, Source: identity.Path,
		SHA256: identity.SHA256, Size: identity.Size,
	}); err != nil {
		t.Fatal(err)
	}

	executed, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task: "inspect Go build info", TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if executed.InitialPlan == nil || executed.InitialPlan.Mode == "complete" ||
		len(executed.InitialPlan.NextStepIDs) == 0 {
		t.Fatalf("execution did not receive a pending EvidencePlan: %+v", executed.InitialPlan)
	}
	if len(executed.Steps) != len(executed.InitialPlan.NextStepIDs) || len(executed.Evidence) != 1 {
		t.Fatalf("executor did not consume exactly NextStepIDs: plan=%+v steps=%+v evidence=%+v",
			executed.InitialPlan.NextStepIDs, executed.Steps, executed.Evidence)
	}
	if executed.Steps[0].Status != "completed" || executed.Steps[0].EvidenceID != executed.Evidence[0].ID {
		t.Fatalf("step result is not linked to persisted Evidence: %+v %+v", executed.Steps, executed.Evidence)
	}
	evidence := executed.Evidence[0]
	outputHash := sha256.Sum256([]byte(evidence.RawExcerpt))
	if executed.Steps[0].OutputSHA256 != hex.EncodeToString(outputHash[:]) || executed.Steps[0].OutputBytes != len(evidence.RawExcerpt) {
		t.Fatalf("step output hash does not match the persisted excerpt: step=%+v evidence=%+v", executed.Steps[0], evidence)
	}

	if evidence.Kind != "go-build-info" || evidence.SourceSHA256 != identity.SHA256 ||
		evidence.SourcePath != identity.Path || evidence.RawExcerpt == "" {
		t.Fatalf("execution Evidence is not source-bound: %+v", evidence)
	}
	if executed.Preparation.EvidencePlan == nil || executed.Preparation.EvidencePlan.Mode != "complete" {
		t.Fatalf("refreshed EvidencePlan did not close the executed requirement: %+v", executed.Preparation.EvidencePlan)
	}
	foundCovered := false
	for _, requirement := range executed.Preparation.EvidencePlan.Requirements {
		if requirement.ID == "go-build-info" {
			foundCovered = requirement.Status == "covered" && requirement.Satisfied &&
				requirement.Durable && len(requirement.EvidenceIDs) == 1 &&
				requirement.EvidenceIDs[0] == evidence.ID
		}
	}
	if !foundCovered {
		t.Fatalf("Go build-info requirement was not durably covered: %+v", executed.Preparation.EvidencePlan.Requirements)
	}

	finding, err := service.AddCaseFinding(value.ID, casebook.FindingRequest{
		Title:      "Embedded Go build metadata observed",
		Conclusion: "The exact target contains readable embedded Go build metadata.",
		Strength:   "observed", Confidence: "high", Category: "inventory",
		Status: "informational", EvidenceIDs: []string{evidence.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	path, err := service.AddCasePath(value.ID, casebook.PathRequest{
		Title:    "Review embedded Go build metadata",
		Details:  "Use the captured metadata evidence to review declared module and build settings.",
		PathType: "analysis", Start: "source-bound Go metadata evidence",
		Goal:       "reviewed dependency and build-setting declarations",
		FindingIDs: []string{finding.ID},
		Steps: []casebook.PathStep{{
			Action:      "review module and build-setting declarations",
			EvidenceIDs: []string{evidence.ID}, FindingIDs: []string{finding.ID},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	stored, _, err := service.cases.Snapshot(value.ID)
	if err != nil {
		t.Fatal(err)
	}
	again, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task: "inspect Go build info", TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Steps) != 0 || len(again.Evidence) != 0 ||
		again.Preparation.EvidencePlan == nil || again.Preparation.EvidencePlan.Mode != "complete" {
		t.Fatalf("completed plan was executed again: %+v", again)
	}
	if len(stored.Evidence) != 1 || len(stored.Findings) != 1 || len(stored.Paths) != 1 ||
		stored.Findings[0].EvidenceIDs[0] != evidence.ID ||
		stored.Paths[0].FindingIDs[0] != finding.ID ||
		stored.Paths[0].Steps[0].EvidenceIDs[0] != evidence.ID ||
		stored.Paths[0].Steps[0].FindingIDs[0] != finding.ID ||
		path.ID != stored.Paths[0].ID {
		t.Fatalf("Evidence -> Finding -> Path trace is incomplete: %+v", stored)
	}
}

func TestExecuteEvidencePlanRequiresVerifiedCaseTargetBinding(t *testing.T) {
	root, _ := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.CreateCase(casebook.CreateRequest{
		Title: "unbound execution must stop", Route: "pe-static",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task: "inspect Go build info", TargetPath: executable, CaseID: value.ID,
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "artifact") {
		t.Fatalf("executor accepted a Case without an exact target artifact: %v", err)
	}
	stored, _, err := service.cases.Snapshot(value.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Evidence) != 0 {
		t.Fatalf("unbound execution persisted Evidence: %+v", stored.Evidence)
	}
}

func TestGoMetadataCoreExecutorReadsCompleteTargetSHA256BoundInventory(t *testing.T) {
	root, _ := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "go-core-target.exe")
	body, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, body, 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	output, err := service.executeGoMetadataCore(identity)
	if err != nil {
		t.Fatal(err)
	}
	var excerpt goMetadataEvidenceExcerpt
	if err := json.Unmarshal(output.Raw, &excerpt); err != nil {
		t.Fatalf("decode built-in evidence excerpt: %v", err)
	}
	if excerpt.SHA256 != identity.SHA256 || !excerpt.BuildInfoAvailable ||
		!excerpt.CoverageComplete || excerpt.Pages < 1 ||
		len(excerpt.Records) != excerpt.TotalRecords ||
		output.Pages != excerpt.Pages || output.Records != excerpt.TotalRecords {
		t.Fatalf("built-in Go metadata coverage is incomplete: %+v output=%+v", excerpt, output)
	}
}
func TestResolveExecutableEvidenceStepsAcceptsBuiltInGoFallback(t *testing.T) {
	plan := evidenceplan.Plan{
		Mode: "core_escalation", NextStage: "core",
		NextStepIDs:         []string{"go-metadata-core"},
		MissingRequirements: []string{"go-build-info"},
		Stages: []evidenceplan.StageResult{{
			ID: "core", Steps: []evidenceplan.StepResult{{
				ID: "go-metadata-core", Ready: true, Produces: []string{"go-build-info"},
			}},
		}},
	}
	steps, err := resolveExecutableEvidenceSteps(plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 1 || steps[0].ID != "go-metadata-core" {
		t.Fatalf("built-in fallback was not selected exactly: %+v", steps)
	}
}
func TestResolveExecutableEvidenceStepsRejectsMixedUnsupportedSteps(t *testing.T) {
	plan := evidenceplan.Plan{
		Mode: "fast_first", NextStage: "fast",
		NextStepIDs: []string{"go-build-metadata", "radare2-inventory"}, MissingRequirements: []string{"go-build-info", "native-inventory"},
		Stages: []evidenceplan.StageResult{{
			ID: "fast", Steps: []evidenceplan.StepResult{
				{ID: "go-build-metadata", Ready: true, Produces: []string{"go-build-info"}, Tools: []evidenceplan.ToolStatus{{Name: "go", Available: true, HealthStatus: "identity-verified", ExecutableSHA256: strings.Repeat("a", 64)}}},
				{ID: "radare2-inventory", Ready: true, Produces: []string{"native-inventory"}},
			},
		}},
	}
	if _, err := resolveExecutableEvidenceSteps(plan); err == nil ||
		!strings.Contains(err.Error(), "radare2-inventory") {
		t.Fatalf("mixed plan did not fail closed before execution: %v", err)
	}
}

func TestExecuteEvidencePlanPersistsNativeInventoryWhenRadare2Available(t *testing.T) {
	root, sourceRoot := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	index, err := service.ScanTools()
	if err != nil {
		t.Fatal(err)
	}
	radare2, ok := index.ByName("radare2")
	if !ok || !radare2.Available || radare2.HealthStatus != "identity-verified" ||
		!isEvidenceSHA256(radare2.ExecutableIdentity.SHA256) {
		t.Skipf("identity-verified radare2 is unavailable: %+v", radare2)
	}
	target := filepath.Join(sourceRoot, "testdata", "mcp-smoke.exe")
	if _, err := os.Stat(target); err != nil {
		t.Skipf("native PE fixture is unavailable: %v", err)
	}
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.CreateCase(casebook.CreateRequest{
		Title: "radare2 native inventory execution", Route: "pe-static",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AddCaseArtifact(value.ID, casebook.ArtifactRequest{
		Kind: "binary", Identity: identity.ID, Source: identity.Path,
		SHA256: identity.SHA256, Size: identity.Size,
	}); err != nil {
		t.Fatal(err)
	}

	executed, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task:       "inspect PE headers sections imports exports and strings",
		TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatalf("execute radare2 inventory: %v", err)
	}
	if executed.InitialPlan == nil || len(executed.InitialPlan.NextStepIDs) != 1 ||
		executed.InitialPlan.NextStepIDs[0] != "radare2-inventory" {
		t.Fatalf("native inventory was not the exact planned step: %+v", executed.InitialPlan)
	}
	if len(executed.Steps) != 1 || executed.Steps[0].StepID != "radare2-inventory" ||
		executed.Steps[0].Status != "completed" ||
		executed.Steps[0].Tool != "radare2" ||
		executed.Steps[0].ToolSHA256 != radare2.ExecutableIdentity.SHA256 {
		t.Fatalf("radare2 execution result=%+v", executed.Steps)
	}
	if len(executed.Evidence) != 1 {
		t.Fatalf("expected one native-inventory Evidence record, got %+v", executed.Evidence)
	}
	evidence := executed.Evidence[0]
	if evidence.Kind != "native-inventory" || evidence.SourceSHA256 != identity.SHA256 ||
		evidence.SourcePath != identity.Path || evidence.RawExcerpt == "" {
		t.Fatalf("native inventory Evidence is not source-bound: %+v", evidence)
	}
	var excerpt struct {
		Format   string            `json:"format"`
		Arch     string            `json:"arch"`
		Bits     int               `json:"bits"`
		Sections []json.RawMessage `json:"sections"`
		Imports  []json.RawMessage `json:"imports"`
		Exports  []json.RawMessage `json:"exports"`
		Strings  []struct {
			String string `json:"string"`
		} `json:"strings_sample"`
		StringsTotal    int    `json:"strings_total"`
		RawOutputSHA256 string `json:"raw_output_sha256"`
	}
	if err := json.Unmarshal([]byte(evidence.RawExcerpt), &excerpt); err != nil {
		t.Fatalf("decode native inventory excerpt: %v", err)
	}
	if excerpt.Format == "" || excerpt.Arch == "" || excerpt.Bits == 0 ||
		len(excerpt.Sections) == 0 || len(excerpt.Strings) == 0 ||
		excerpt.StringsTotal < len(excerpt.Strings) || !isEvidenceSHA256(excerpt.RawOutputSHA256) {
		t.Fatalf("native inventory coverage is incomplete: %+v", excerpt)
	}
	if executed.Preparation.EvidencePlan == nil || executed.Preparation.EvidencePlan.Mode != "complete" ||
		executed.PlanRefreshError != "" {
		t.Fatalf("native-inventory requirement was not closed: %+v", executed)
	}
}

func TestResolveExecutableEvidenceStepsAcceptsVerifiedRadare2Inventory(t *testing.T) {
	plan := evidenceplan.Plan{
		Mode: "fast_first", NextStage: "fast",
		NextStepIDs:         []string{"radare2-inventory"},
		MissingRequirements: []string{"native-inventory"},
		Stages: []evidenceplan.StageResult{{
			ID: "fast", Steps: []evidenceplan.StepResult{{
				ID: "radare2-inventory", Ready: true, Produces: []string{"native-inventory"},
				Tools: []evidenceplan.ToolStatus{{
					Name: "radare2", Available: true, HealthStatus: "identity-verified",
					ExecutableSHA256: strings.Repeat("a", 64),
				}},
			}},
		}},
	}
	steps, err := resolveExecutableEvidenceSteps(plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 1 || steps[0].ID != "radare2-inventory" {
		t.Fatalf("radare2 inventory was not selected exactly: %+v", steps)
	}
}

func TestResolveExecutableEvidenceStepsRejectsUnverifiedRadare2Inventory(t *testing.T) {
	plan := evidenceplan.Plan{
		Mode: "fast_first", NextStage: "fast",
		NextStepIDs:         []string{"radare2-inventory"},
		MissingRequirements: []string{"native-inventory"},
		Stages: []evidenceplan.StageResult{{
			ID: "fast", Steps: []evidenceplan.StepResult{{
				ID: "radare2-inventory", Ready: true, Produces: []string{"native-inventory"},
				Tools: []evidenceplan.ToolStatus{{
					Name: "radare2", Available: true, HealthStatus: "identity-unverified",
					ExecutableSHA256: strings.Repeat("a", 64),
				}},
			}},
		}},
	}
	if _, err := resolveExecutableEvidenceSteps(plan); err == nil ||
		!strings.Contains(err.Error(), "identity-verified radare2") {
		t.Fatalf("unverified radare2 identity was accepted: %v", err)
	}
}

func TestExecuteEvidencePlanBoundsRadare2StringsOnRealSampleWhenAvailable(t *testing.T) {
	root, sourceRoot := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	index, err := service.ScanTools()
	if err != nil {
		t.Fatal(err)
	}
	radare2, ok := index.ByName("radare2")
	if !ok || !radare2.Available || radare2.HealthStatus != "identity-verified" {
		t.Skipf("identity-verified radare2 is unavailable: %+v", radare2)
	}
	target := filepath.Join(sourceRoot, "ReverseResearch-MCP.exe")
	if _, err := os.Stat(target); err != nil {
		t.Skipf("large real Go sample is unavailable: %v", err)
	}
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.CreateCase(casebook.CreateRequest{
		Title: "bounded radare2 inventory real sample", Route: "pe-static",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AddCaseArtifact(value.ID, casebook.ArtifactRequest{
		Kind: "binary", Identity: identity.ID, Source: identity.Path,
		SHA256: identity.SHA256, Size: identity.Size,
	}); err != nil {
		t.Fatal(err)
	}
	executed, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task:       "inspect PE sections imports exports and strings",
		TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatalf("execute bounded radare2 inventory: %v", err)
	}
	if len(executed.Evidence) != 1 || executed.Evidence[0].Kind != "native-inventory" {
		t.Fatalf("real sample native inventory Evidence=%+v", executed.Evidence)
	}
	var excerpt radare2InventoryExcerpt
	if err := json.Unmarshal([]byte(executed.Evidence[0].RawExcerpt), &excerpt); err != nil {
		t.Fatalf("decode bounded real sample Evidence: %v", err)
	}
	if excerpt.StringsTotal <= nativeInventoryStringSample ||
		len(excerpt.StringsSample) != nativeInventoryStringSample ||
		!excerpt.StringsSampleLimited ||
		excerpt.ExportsTotal <= nativeInventorySymbolSample ||
		len(excerpt.ExportsSample) != nativeInventorySymbolSample ||
		!excerpt.ExportsSampleLimited ||
		excerpt.RawOutputBytes <= evidenceStepOutputLimit ||
		!isEvidenceSHA256(excerpt.RawOutputSHA256) ||
		len(executed.Evidence[0].RawExcerpt) >= evidenceStepOutputLimit {
		t.Fatalf("large output was not reduced to a bounded, traceable Evidence excerpt: total=%d sampled=%d raw_bytes=%d excerpt_bytes=%d",
			excerpt.StringsTotal, len(excerpt.StringsSample), excerpt.RawOutputBytes, len(executed.Evidence[0].RawExcerpt))
	}
	if executed.Preparation.EvidencePlan == nil || executed.Preparation.EvidencePlan.Mode != "complete" {
		t.Fatalf("bounded real sample native inventory did not close the plan: %+v", executed.Preparation.EvidencePlan)
	}
}

func TestResolveExecutableEvidenceStepsAcceptsVerifiedDiESignature(t *testing.T) {
	plan := evidenceplan.Plan{
		Mode: "fast_first", NextStage: "fast",
		NextStepIDs:         []string{"die-signature"},
		MissingRequirements: []string{"packer-triage"},
		Stages: []evidenceplan.StageResult{{
			ID: "fast", Steps: []evidenceplan.StepResult{{
				ID: "die-signature", Ready: true, Produces: []string{"packer-triage"},
				Tools: []evidenceplan.ToolStatus{{
					Name: "die", Available: true, HealthStatus: "identity-verified",
					ExecutableSHA256: strings.Repeat("b", 64),
				}},
			}},
		}},
	}
	steps, err := resolveExecutableEvidenceSteps(plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 1 || steps[0].ID != "die-signature" {
		t.Fatalf("DiE signature step was not selected exactly: %+v", steps)
	}
}

func TestResolveExecutableEvidenceStepsRejectsUnverifiedDiESignature(t *testing.T) {
	plan := evidenceplan.Plan{
		Mode: "fast_first", NextStage: "fast",
		NextStepIDs:         []string{"die-signature"},
		MissingRequirements: []string{"packer-triage"},
		Stages: []evidenceplan.StageResult{{
			ID: "fast", Steps: []evidenceplan.StepResult{{
				ID: "die-signature", Ready: true, Produces: []string{"packer-triage"},
				Tools: []evidenceplan.ToolStatus{{
					Name: "die", Available: true, HealthStatus: "identity-unverified",
					ExecutableSHA256: strings.Repeat("b", 64),
				}},
			}},
		}},
	}
	if _, err := resolveExecutableEvidenceSteps(plan); err == nil ||
		!strings.Contains(err.Error(), "identity-verified DiE") {
		t.Fatalf("unverified DiE identity was accepted: %v", err)
	}
}

func TestExecuteEvidencePlanPersistsDiESignatureWhenAvailable(t *testing.T) {
	root, sourceRoot := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	index, err := service.ScanTools()
	if err != nil {
		t.Fatal(err)
	}
	die, ok := index.ByName("die")
	if !ok || !die.Available || die.HealthStatus != "identity-verified" ||
		!isEvidenceSHA256(die.ExecutableIdentity.SHA256) {
		t.Skipf("identity-verified DiE CLI is unavailable: %+v", die)
	}
	target := filepath.Join(sourceRoot, "testdata", "mcp-smoke.exe")
	if _, err := os.Stat(target); err != nil {
		t.Skipf("native PE fixture is unavailable: %v", err)
	}
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.CreateCase(casebook.CreateRequest{
		Title: "DiE signature and entropy execution", Route: "pe-static",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AddCaseArtifact(value.ID, casebook.ArtifactRequest{
		Kind: "binary", Identity: identity.ID, Source: identity.Path,
		SHA256: identity.SHA256, Size: identity.Size,
	}); err != nil {
		t.Fatal(err)
	}
	executed, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task:       "identify compiler and packer signatures and entropy",
		TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatalf("execute DiE signature and entropy triage: %v", err)
	}
	hasStep := func(values []string, target string) bool {
		for _, value := range values {
			if value == target {
				return true
			}
		}
		return false
	}
	if executed.InitialPlan == nil ||
		!hasStep(executed.InitialPlan.NextStepIDs, "die-signature") ||
		!hasStep(executed.InitialPlan.NextStepIDs, "radare2-inventory") {
		t.Fatalf("signature and native inventory were not the exact planned steps: %+v", executed.InitialPlan)
	}
	if len(executed.Steps) != len(executed.InitialPlan.NextStepIDs) || len(executed.Evidence) != 2 {
		t.Fatalf("executor did not consume the complete planned step set: steps=%+v evidence=%+v", executed.Steps, executed.Evidence)
	}
	dieStepFound := false
	for _, step := range executed.Steps {
		if step.StepID == "die-signature" {
			dieStepFound = step.Status == "completed" && step.Tool == "die" &&
				step.ToolSHA256 == die.ExecutableIdentity.SHA256
		}
	}
	if !dieStepFound {
		t.Fatalf("DiE step was not identity-verified and completed: %+v", executed.Steps)
	}
	var dieEvidence *casebook.Evidence
	var nativeEvidence *casebook.Evidence
	for i := range executed.Evidence {
		switch executed.Evidence[i].Kind {
		case "packer-triage":
			dieEvidence = &executed.Evidence[i]
		case "native-inventory":
			nativeEvidence = &executed.Evidence[i]
		}
	}
	if dieEvidence == nil || nativeEvidence == nil ||
		dieEvidence.SourceSHA256 != identity.SHA256 || nativeEvidence.SourceSHA256 != identity.SHA256 ||
		dieEvidence.SourcePath != identity.Path || nativeEvidence.SourcePath != identity.Path {
		t.Fatalf("multi-tool Evidence is not source-bound: %+v", executed.Evidence)
	}
	var excerpt dieSignatureExcerpt
	if err := json.Unmarshal([]byte(dieEvidence.RawExcerpt), &excerpt); err != nil {
		t.Fatalf("decode DiE Evidence: %v", err)
	}
	if excerpt.FileType == "" || excerpt.Size != identity.Size || excerpt.SignatureTotal == 0 ||
		len(excerpt.SignatureSample) == 0 || excerpt.EntropyStatus == "" ||
		len(excerpt.EntropyRecords) == 0 || !isEvidenceSHA256(excerpt.RawOutputSHA256) ||
		!isEvidenceSHA256(excerpt.SignatureOutputSHA256) ||
		!isEvidenceSHA256(excerpt.EntropyOutputSHA256) {
		t.Fatalf("DiE signature/entropy coverage is incomplete: %+v", excerpt)
	}
	if executed.Preparation.EvidencePlan == nil || executed.Preparation.EvidencePlan.Mode != "complete" ||
		executed.PlanRefreshError != "" {
		t.Fatalf("native-inventory and packer-triage requirements were not closed: %+v", executed)
	}
}

func TestExecuteEvidencePlanPersistsASARInventoryAndWebpackClues(t *testing.T) {
	root, sourceRoot := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sourceRoot, "app.asar")
	if err := os.WriteFile(target, testfixture.JavaScriptBundlerASAR(), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.CreateCase(casebook.CreateRequest{
		Title: "Electron ASAR inventory", Route: "js-web",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AddCaseArtifact(value.ID, casebook.ArtifactRequest{
		Kind: "binary", Identity: identity.ID, Source: identity.Path,
		SHA256: identity.SHA256, Size: identity.Size,
	}); err != nil {
		t.Fatal(err)
	}

	executed, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task:       "Electron ASAR inventory with Webpack module clues",
		TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatalf("execute ASAR inventory: %v", err)
	}
	if executed.InitialPlan == nil || len(executed.InitialPlan.NextStepIDs) != 1 ||
		executed.InitialPlan.NextStepIDs[0] != "asar-inventory" {
		t.Fatalf("ASAR inventory was not the exact planned step: %+v", executed.InitialPlan)
	}
	if len(executed.Steps) != 1 || executed.Steps[0].StepID != "asar-inventory" ||
		executed.Steps[0].Status != "completed" || executed.Steps[0].Tool != "builtin" ||
		len(executed.Evidence) != 1 {
		t.Fatalf("ASAR inventory execution=%+v evidence=%+v", executed.Steps, executed.Evidence)
	}
	evidence := executed.Evidence[0]
	if evidence.Kind != "bundle-inventory" || evidence.SourceSHA256 != identity.SHA256 ||
		evidence.SourcePath != identity.Path || evidence.Coverage != "complete" ||
		evidence.RawExcerpt == "" || len(evidence.RawExcerpt) > evidenceStepOutputLimit {
		t.Fatalf("ASAR Evidence is not complete and source-bound: %+v", evidence)
	}

	var excerpt struct {
		Archive              appinspect.ASARInventoryReport       `json:"archive"`
		Application          *appinspect.ApplicationSummaryReport `json:"application"`
		ModuleAnalysisStatus string                               `json:"module_analysis_status"`
		ModuleAnalysisError  string                               `json:"module_analysis_error,omitempty"`
	}
	if err := json.Unmarshal([]byte(evidence.RawExcerpt), &excerpt); err != nil {
		t.Fatalf("decode ASAR Evidence: %v", err)
	}
	if !excerpt.Archive.InventoryComplete || excerpt.Archive.TotalEntries != 1 ||
		excerpt.Archive.JavaScriptEntries != 1 || excerpt.Archive.WebpackPathCandidatesCount == 0 ||
		!isEvidenceSHA256(excerpt.Archive.InventorySHA256) {
		t.Fatalf("ASAR inventory summary is incomplete: %+v", excerpt.Archive)
	}
	if excerpt.ModuleAnalysisStatus != "complete" || excerpt.Application == nil ||
		!excerpt.Application.InventoryComplete || excerpt.Application.TotalVirtualModules == 0 ||
		excerpt.Application.TotalBundleFacts == 0 ||
		!isEvidenceSHA256(excerpt.Application.ModuleGraphSHA256) {
		t.Fatalf("Webpack module clue summary is incomplete: status=%s application=%+v error=%s",
			excerpt.ModuleAnalysisStatus, excerpt.Application, excerpt.ModuleAnalysisError)
	}

	if executed.Preparation.EvidencePlan == nil || executed.Preparation.EvidencePlan.Mode != "complete" ||
		executed.PlanRefreshError != "" {
		t.Fatalf("ASAR bundle-inventory requirement was not closed: %+v", executed.Preparation.EvidencePlan)
	}
}

func TestExecuteEvidencePlanRejectsNonASARForASARInventory(t *testing.T) {
	root, sourceRoot := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sourceRoot, "ReverseResearch-MCP.exe")
	if _, err := os.Stat(target); err != nil {
		t.Skipf("PE fixture is unavailable: %v", err)
	}
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.CreateCase(casebook.CreateRequest{
		Title: "reject non-ASAR target", Route: "js-web",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AddCaseArtifact(value.ID, casebook.ArtifactRequest{
		Kind: "binary", Identity: identity.ID, Source: identity.Path,
		SHA256: identity.SHA256, Size: identity.Size,
	}); err != nil {
		t.Fatal(err)
	}
	executed, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task: "Electron ASAR inventory", TargetPath: target, CaseID: value.ID,
	})
	if err == nil || !strings.Contains(err.Error(), "requires an Electron .asar archive") {
		t.Fatalf("non-ASAR target was accepted: result=%+v err=%v", executed, err)
	}
	if len(executed.Evidence) != 0 {
		t.Fatalf("non-ASAR target produced Evidence: %+v", executed.Evidence)
	}
}

func TestExecuteEvidencePlanPersistsSourceLinkedJavaScriptModuleGraph(t *testing.T) {
	root, sourceRoot := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sourceRoot, "app.asar")
	if err := os.WriteFile(target, testfixture.JavaScriptBundlerASAR(), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.CreateCase(casebook.CreateRequest{
		Title: "Electron Webpack module graph", Route: "js-web",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AddCaseArtifact(value.ID, casebook.ArtifactRequest{
		Kind: "binary", Identity: identity.ID, Source: identity.Path,
		SHA256: identity.SHA256, Size: identity.Size,
	}); err != nil {
		t.Fatal(err)
	}

	task := "Electron ASAR inventory and Webpack module graph with factory, entry and async chunk relations"
	inventory, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task: task, TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatalf("execute ASAR inventory: %v", err)
	}
	if inventory.InitialPlan == nil || len(inventory.InitialPlan.NextStepIDs) != 1 ||
		inventory.InitialPlan.NextStepIDs[0] != "asar-inventory" {
		t.Fatalf("Fast Path did not select the exact ASAR inventory step: %+v", inventory.InitialPlan)
	}
	if len(inventory.Evidence) != 1 || inventory.Evidence[0].Kind != "bundle-inventory" {
		t.Fatalf("ASAR inventory Evidence missing: %+v", inventory.Evidence)
	}

	executed, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task: task, TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatalf("execute JavaScript module graph: %v", err)
	}
	if executed.InitialPlan == nil || executed.InitialPlan.NextStage != "core" ||
		len(executed.InitialPlan.NextStepIDs) != 1 ||
		executed.InitialPlan.NextStepIDs[0] != "javascript-ast" {
		t.Fatalf("Core Path did not select the exact JavaScript AST step: %+v", executed.InitialPlan)
	}
	if len(executed.Steps) != 1 || executed.Steps[0].StepID != "javascript-ast" ||
		executed.Steps[0].Status != "completed" || executed.Steps[0].Tool != "builtin" ||
		len(executed.Evidence) != 1 {
		t.Fatalf("JavaScript AST execution=%+v evidence=%+v", executed.Steps, executed.Evidence)
	}
	evidence := executed.Evidence[0]
	if evidence.Kind != "module-graph" || evidence.SourceSHA256 != identity.SHA256 ||
		evidence.SourcePath != identity.Path || evidence.Coverage != "complete" ||
		evidence.RawExcerpt == "" || len(evidence.RawExcerpt) > evidenceStepOutputLimit {
		t.Fatalf("module-graph Evidence is not complete and source-bound: %+v", evidence)
	}
	var graph appinspect.ApplicationGraphSummaryReport
	if err := json.Unmarshal([]byte(evidence.RawExcerpt), &graph); err != nil {
		t.Fatalf("decode module-graph Evidence: %v", err)
	}
	if graph.SHA256 != identity.SHA256 || !graph.InventoryComplete || graph.SampleLimit != 16 || graph.SampleLimited ||
		!isEvidenceSHA256(graph.GraphSHA256) || graph.ASARInventory == nil ||
		graph.ASARInventory.SHA256 != identity.SHA256 ||
		graph.TotalModules != 1 || graph.TotalVirtualModules < 2 ||
		graph.TotalEntryCandidates == 0 || graph.TotalChunkCandidates == 0 ||
		graph.TotalChunkRegistrations == 0 || graph.TotalExports == 0 {
		t.Fatalf("module-graph Evidence summary is incomplete: %+v", graph)
	}
	kinds := map[string]bool{}
	for _, record := range graph.RecordSample {
		if record.Type == "relation" || record.Type == "virtual-module" {
			kinds[record.Kind] = true
		}
	}
	for _, kind := range []string{
		"bundle-module-candidate", "bundle-module-request", "bundle-entry-candidate",
		"bundle-async-chunk-candidate", "bundle-chunk", "bundle-registration-candidate",
		"bundle-export-candidate",
	} {
		if !kinds[kind] {
			t.Fatalf("persisted module graph omitted %s: %v", kind, kinds)
		}
	}
	if executed.Preparation.EvidencePlan == nil ||
		executed.Preparation.EvidencePlan.Mode != "complete" ||
		executed.PlanRefreshError != "" {
		t.Fatalf("module-graph requirement was not closed: %+v", executed.Preparation.EvidencePlan)
	}
}

func TestExecuteEvidencePlanRejectsNonASARForJavaScriptGraph(t *testing.T) {
	root, sourceRoot := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sourceRoot, "ReverseResearch-MCP.exe")
	if _, err := os.Stat(target); err != nil {
		t.Skipf("PE fixture is unavailable: %v", err)
	}
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.CreateCase(casebook.CreateRequest{
		Title: "reject non-ASAR module graph", Route: "js-web",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AddCaseArtifact(value.ID, casebook.ArtifactRequest{
		Kind: "binary", Identity: identity.ID, Source: identity.Path,
		SHA256: identity.SHA256, Size: identity.Size,
	}); err != nil {
		t.Fatal(err)
	}
	executed, err := service.ExecuteEvidencePlan(context.Background(), PrepareOptions{
		Task: "Electron module graph", TargetPath: target, CaseID: value.ID,
	})
	if err == nil || !strings.Contains(err.Error(), "requires an Electron .asar archive") {
		t.Fatalf("non-ASAR target was accepted: result=%+v err=%v", executed, err)
	}
	if len(executed.Evidence) != 0 {
		t.Fatalf("non-ASAR target produced Evidence: %+v", executed.Evidence)
	}
}
