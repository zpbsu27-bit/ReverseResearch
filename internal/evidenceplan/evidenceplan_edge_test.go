package evidenceplan

import "testing"

func TestMeasuredTargetIdentityIsNotDowngradedByUnboundCaseEvidence(t *testing.T) {
	registry := loadTestRegistry(t)
	plan, ok := registry.Plan(Request{
		RouteID: "pe-static", Task: "identify this target file", TargetSHA256: testSHA,
		Case: CaseBinding{ID: "case-measured", Status: "verified"},
		Evidence: []EvidenceRecord{{
			ID: "ev-old-target", Kind: "target-identity", Confidence: "observed",
			Authority: "controlled-run", Coverage: "complete",
			SourceBound: false, SourceCurrent: false,
		}},
	})
	if !ok {
		t.Fatal("PE evidence profile not selected")
	}
	for _, requirement := range plan.Requirements {
		if requirement.ID != "target-identity" {
			continue
		}
		if requirement.Status != "measured" || !requirement.Satisfied || requirement.Durable {
			t.Fatalf("freshly measured identity was downgraded: %+v", requirement)
		}
		return
	}
	t.Fatal("target identity requirement was not selected")
}

func TestEscalationsOnlyIncludeRequirementsWithReadyProducerSteps(t *testing.T) {
	profile := Profile{
		ID: "test", RouteID: "test", Description: "test profile",
		Requirements: []Requirement{
			{ID: "fast-gap", Kind: "fast-gap", Description: "fast inventory", StageID: "fast", MinimumConfidence: "observed", Default: true},
			{ID: "core-go", Kind: "core-go", Description: "Go evidence", StageID: "core", MinimumConfidence: "observed", Signals: []string{"core"}},
			{ID: "core-r2", Kind: "core-r2", Description: "radare2 evidence", StageID: "core", MinimumConfidence: "observed", Signals: []string{"core"}},
		},
		Stages: []Stage{
			{ID: "fast", Title: "Fast", Description: "first pass", Steps: []Step{
				{ID: "fast-step", Description: "built-in fast step", Produces: []string{"fast-gap"}, BuiltIn: true},
			}},
			{ID: "core", Title: "Core", Description: "escalation", Steps: []Step{
				{ID: "core-go-step", Description: "Go producer", Tools: []string{"go"}, Produces: []string{"core-go"}},
				{ID: "core-r2-step", Description: "radare2 producer", Tools: []string{"radare2"}, Produces: []string{"core-r2"}},
			}},
		},
	}
	registry := &Registry{byRoute: map[string]Profile{"test": profile}}
	plan, ok := registry.Plan(Request{
		RouteID: "test", Task: "core analysis", Tools: verifiedIndex("go"),
	})
	if !ok || plan.Mode != "fast_first" || plan.NextStage != "fast" {
		t.Fatalf("initial Fast Path was not selected: %+v", plan)
	}
	if len(plan.Escalations) != 1 {
		t.Fatalf("unexpected escalation candidates: %+v", plan.Escalations)
	}
	escalation := plan.Escalations[0]
	if escalation.StageID != "core" || !escalation.Ready || len(escalation.MissingRequirements) != 1 || escalation.MissingRequirements[0] != "core-go" {
		t.Fatalf("escalation included a requirement with no ready producer: %+v", escalation)
	}
}
