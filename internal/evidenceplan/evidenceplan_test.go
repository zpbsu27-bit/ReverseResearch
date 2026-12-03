package evidenceplan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"reverseresearch/internal/toolindex"
)

const testSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func loadTestRegistry(t *testing.T) *Registry {
	t.Helper()
	registry, err := Load(filepath.Join("..", "..", "config", "evidence-plans.json"), []string{
		"native-static", "pe-static", "linux-native", "android-static", "android-code", "js-web",
	})
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func verifiedIndex(names ...string) toolindex.Index {
	index := toolindex.Index{}
	for _, name := range names {
		index.Tools = append(index.Tools, toolindex.Tool{
			Name: name, Available: true, HealthStatus: "identity-verified",
			ExecutableIdentity: toolindex.ExecutableIdentity{SHA256: testSHA},
		})
	}
	return index
}

func durableEvidence(kind string) EvidenceRecord {
	return EvidenceRecord{
		ID: "ev-" + kind, Kind: kind, Confidence: "observed",
		Authority: "controlled-run", Coverage: "complete",
		SourceBound: true, SourceCurrent: true,
	}
}

func TestNativeFastFirstThenCoreOnlyForRequestedGap(t *testing.T) {
	registry := loadTestRegistry(t)
	request := Request{
		RouteID: "native-static", Task: "decompile function and produce xrefs call graph",
		TargetSHA256: testSHA, Tools: verifiedIndex("radare2", "ghidra"),
	}
	first, ok := registry.Plan(request)
	if !ok {
		t.Fatal("native evidence profile not selected")
	}
	if first.Mode != "fast_first" || first.NextStage != "fast" {
		t.Fatalf("initial plan = mode %q stage %q", first.Mode, first.NextStage)
	}
	if !contains(first.MissingRequirements, "code-semantics") {
		t.Fatalf("code semantics gap not recorded: %#v", first.MissingRequirements)
	}

	request.Case = CaseBinding{ID: "case-native", Status: "verified", VerificationValid: true}
	request.Evidence = []EvidenceRecord{
		durableEvidence("target-identity"),
		durableEvidence("native-inventory"),
	}
	second, ok := registry.Plan(request)
	if !ok {
		t.Fatal("native evidence profile disappeared")
	}
	if second.Mode != "core_escalation" || second.NextStage != "core" {
		t.Fatalf("post-fast plan = mode %q stage %q; want core escalation", second.Mode, second.NextStage)
	}
	if len(second.NextStepIDs) == 0 {
		t.Fatal("core escalation has no ready steps")
	}

	request.Evidence = append(request.Evidence, durableEvidence("code-semantics"))
	complete, _ := registry.Plan(request)
	if complete.Mode != "complete" || len(complete.MissingRequirements) != 0 {
		t.Fatalf("complete evidence still escalates: %#v", complete)
	}
}

func TestNativeFallsBackToCoreWhenFastToolIsNotVerified(t *testing.T) {
	registry := loadTestRegistry(t)
	index := toolindex.Index{Tools: []toolindex.Tool{
		{Name: "radare2", Available: true, HealthStatus: "identity-unverified"},
		{Name: "ghidra", Available: true, HealthStatus: "identity-verified"},
	}}
	plan, ok := registry.Plan(Request{
		RouteID: "native-static", Task: "inspect native PE headers",
		TargetSHA256: testSHA, Tools: index,
	})
	if !ok {
		t.Fatal("native evidence profile not selected")
	}
	if plan.Mode != "core_escalation" || plan.NextStage != "core" {
		t.Fatalf("unverified Fast tool was selected: mode=%q stage=%q", plan.Mode, plan.NextStage)
	}
}

func TestAndroidFastInventoryEscalatesOnlyForRequestedDeclarations(t *testing.T) {
	registry := loadTestRegistry(t)
	tools := verifiedIndex("powershell")
	inventoryOnly, ok := registry.Plan(Request{
		RouteID: "android-static", Task: "inspect APK container entries and ABI",
		TargetSHA256: testSHA, Tools: tools,
	})
	if !ok || inventoryOnly.Mode != "fast_first" || inventoryOnly.NextStage != "fast" {
		t.Fatalf("container-only task did not start Fast: %#v", inventoryOnly)
	}

	request := Request{
		RouteID: "android-static", Task: "inspect APK manifest permissions and DEX methods",
		TargetSHA256: testSHA, Tools: tools,
	}
	first, _ := registry.Plan(request)
	if first.NextStage != "fast" {
		t.Fatalf("Android first stage = %q", first.NextStage)
	}
	request.Case = CaseBinding{ID: "case-android", Status: "verified"}
	request.Evidence = []EvidenceRecord{
		durableEvidence("target-identity"),
		durableEvidence("package-inventory"),
	}
	second, _ := registry.Plan(request)
	if second.Mode != "core_escalation" || second.NextStage != "core" {
		t.Fatalf("Android declaration gaps did not escalate: mode=%q stage=%q", second.Mode, second.NextStage)
	}
}

func TestUnboundOrStaleEvidenceDoesNotCloseGap(t *testing.T) {
	registry := loadTestRegistry(t)
	request := Request{
		RouteID: "native-static", Task: "inspect native PE headers",
		TargetSHA256: testSHA, Tools: verifiedIndex("radare2"),
		Case: CaseBinding{ID: "case-stale", Status: "verified"},
		Evidence: []EvidenceRecord{
			{ID: "ev-target", Kind: "target-identity", Confidence: "observed", Authority: "controlled-run", Coverage: "complete", SourceBound: true, SourceCurrent: true},
			{ID: "ev-inventory", Kind: "native-inventory", Confidence: "observed", Authority: "controlled-run", Coverage: "complete", SourceBound: true, SourceCurrent: false},
		},
	}
	plan, _ := registry.Plan(request)
	if !contains(plan.MissingRequirements, "native-inventory") {
		t.Fatalf("stale inventory evidence closed the gap: %#v", plan.Requirements)
	}
	for _, requirement := range plan.Requirements {
		if requirement.ID == "native-inventory" && requirement.Status != "stale" {
			t.Fatalf("inventory status = %q; want stale", requirement.Status)
		}
	}
}

func TestGoBuildInfoTaskDoesNotRequestNativeInventory(t *testing.T) {
	registry := loadTestRegistry(t)
	plan, ok := registry.Plan(Request{
		RouteID: "pe-static", Task: "inspect Go build info dependencies",
		TargetSHA256: testSHA, Tools: verifiedIndex("go"),
	})
	if !ok {
		t.Fatal("PE evidence profile not selected")
	}
	for _, requirement := range plan.Requirements {
		if requirement.ID == "native-inventory" {
			t.Fatalf("Go metadata-only task unexpectedly requested native inventory: %#v", plan.Requirements)
		}
	}
	if !contains(requirementIDs(plan.Requirements), "go-build-info") {
		t.Fatalf("Go build-info requirement not selected: %#v", plan.Requirements)
	}
}

func requirementIDs(requirements []RequirementResult) []string {
	ids := make([]string, 0, len(requirements))
	for _, requirement := range requirements {
		ids = append(ids, requirement.ID)
	}
	return ids
}

func TestNoEvidenceProfileForUnclassifiedRoute(t *testing.T) {
	registry := loadTestRegistry(t)
	if _, ok := registry.Plan(Request{RouteID: "unclassified", Task: "unknown task"}); ok {
		t.Fatal("unclassified route was force-fit to an evidence profile")
	}
}

func TestEscalationsOnlyIncludeReadyProducersForMissingRequirements(t *testing.T) {
	plan, ok := loadTestRegistry(t).Plan(Request{
		RouteID: "native-static", Task: "decompile native function and inspect xrefs",
		TargetSHA256: testSHA, Tools: toolindex.Index{},
	})
	if !ok {
		t.Fatal("native evidence profile not selected")
	}
	if plan.Mode != "blocked" {
		t.Fatalf("plan mode=%q; want blocked without identity-verified producers", plan.Mode)
	}
	for _, escalation := range plan.Escalations {
		if escalation.StageID == "core" {
			t.Fatalf("Core escalation was advertised without a ready producer: %+v", escalation)
		}
	}
}

func TestMeasuredTargetIdentityIsNotDowngradedByStaleCaseEvidence(t *testing.T) {
	staleIdentity := durableEvidence("target-identity")
	staleIdentity.SourceCurrent = false
	plan, ok := loadTestRegistry(t).Plan(Request{
		RouteID: "native-static", Task: "inspect native PE headers",
		TargetSHA256: testSHA, Tools: verifiedIndex("radare2"),
		Case:     CaseBinding{ID: "case-stale-identity", Status: "verified"},
		Evidence: []EvidenceRecord{staleIdentity},
	})
	if !ok {
		t.Fatal("native evidence profile not selected")
	}
	for _, requirement := range plan.Requirements {
		if requirement.ID != "target-identity" {
			continue
		}
		if requirement.Status != "measured" || !requirement.Satisfied || requirement.Durable {
			t.Fatalf("freshly measured target identity was downgraded: %+v", requirement)
		}
		return
	}
	t.Fatal("target-identity requirement missing from plan")
}

func TestInvalidTargetSHADoesNotAuthorizeCaseEvidenceReuse(t *testing.T) {
	plan, ok := loadTestRegistry(t).Plan(Request{
		RouteID: "native-static", Task: "inspect native PE headers",
		TargetSHA256: "not-a-sha256", Tools: verifiedIndex("radare2"),
		Case: CaseBinding{ID: "case-invalid-target", Status: "verified"},
		Evidence: []EvidenceRecord{
			durableEvidence("target-identity"), durableEvidence("native-inventory"),
		},
	})
	if !ok {
		t.Fatal("native evidence profile not selected")
	}
	if plan.TargetSHA256 != "" {
		t.Fatalf("invalid target SHA was retained: %q", plan.TargetSHA256)
	}
	if plan.Case.Status != "target_identity_required" {
		t.Fatalf("Case status=%q; want target_identity_required", plan.Case.Status)
	}
	for _, requirement := range plan.Requirements {
		if (requirement.ID == "target-identity" || requirement.ID == "native-inventory") && requirement.Satisfied {
			t.Fatalf("invalid target SHA authorized evidence reuse: %+v", requirement)
		}
	}
}

func TestLoadRequiresProducerInDeclaredRequirementStage(t *testing.T) {
	configPath := filepath.Join("..", "..", "config", "evidence-plans.json")
	body, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var config Config
	if err := json.Unmarshal(body, &config); err != nil {
		t.Fatal(err)
	}
	for profileIndex := range config.Profiles {
		if config.Profiles[profileIndex].ID != "native-static" {
			continue
		}
		for requirementIndex := range config.Profiles[profileIndex].Requirements {
			requirement := &config.Profiles[profileIndex].Requirements[requirementIndex]
			if requirement.ID == "code-semantics" {
				requirement.StageID = "fast"
			}
		}
	}
	mutated, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "evidence-plans.json")
	if err := os.WriteFile(path, mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(path, []string{"native-static", "android-static", "android-code", "js-web", "pe-static", "linux-native"})
	if err == nil {
		t.Fatal("accepted a requirement whose declared stage has no producer")
	}
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
