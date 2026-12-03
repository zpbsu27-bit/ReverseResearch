package core

import (
	"os"
	"path/filepath"
	"testing"

	"reverseresearch/internal/casebook"
)

func TestPrepareWithOptionsReusesOnlyCurrentCaseEvidence(t *testing.T) {
	root, sourceRoot := isolatedCoreRoot(t)
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	targetBytes, err := os.ReadFile(filepath.Join(sourceRoot, "testdata", "mcp-smoke.exe"))
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "sample.exe")
	if err := os.WriteFile(target, targetBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	evidenceSource := filepath.Join(root, "native-inventory.json")
	if err := os.WriteFile(evidenceSource, []byte(`{"sections":[".text",".rdata"],"imports":["ExitProcess"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.cases.Create(casebook.CreateRequest{
		Title: "Native PE evidence-plan test", Route: "pe-static",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.cases.AddArtifact(value.ID, casebook.ArtifactRequest{
		Kind: "binary", Identity: target, Source: target, SHA256: identity.SHA256, Size: identity.Size,
	}); err != nil {
		t.Fatal(err)
	}
	evidence, err := service.cases.AddEvidence(value.ID, casebook.EvidenceRequest{
		Summary: "Native section/import inventory", Kind: "native-inventory",
		SourcePath: evidenceSource, Confidence: "observed", Authority: "controlled-run", Coverage: "complete",
	})
	if err != nil {
		t.Fatal(err)
	}

	prepared, err := service.PrepareWithOptions(PrepareOptions{
		Task: "inspect native PE sections and imports", TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if prepared.EvidencePlan == nil || prepared.EvidencePlan.Case.Status != "verified" {
		t.Fatalf("case evidence was not bound: %+v", prepared.EvidencePlan)
	}
	if prepared.EvidencePlan.Mode != "complete" {
		t.Fatalf("current complete evidence should stop without escalation: %+v", prepared.EvidencePlan)
	}
	found := false
	for _, requirement := range prepared.EvidencePlan.Requirements {
		if requirement.ID == "native-inventory" {
			found = requirement.Status == "covered" && requirement.Durable && len(requirement.EvidenceIDs) == 1 && requirement.EvidenceIDs[0] == evidence.ID
		}
	}
	if !found {
		t.Fatalf("native inventory evidence was not counted: %+v", prepared.EvidencePlan.Requirements)
	}

	// A changed evidence source is not silently reused on the next prepare.
	if err := os.WriteFile(evidenceSource, []byte("changed after capture"), 0o600); err != nil {
		t.Fatal(err)
	}
	stale, err := service.PrepareWithOptions(PrepareOptions{
		Task: "inspect native PE sections and imports", TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stale.EvidencePlan == nil || stale.EvidencePlan.Mode != "fast_first" {
		t.Fatalf("stale evidence should reopen the Fast Path gap: %+v", stale.EvidencePlan)
	}
	for _, requirement := range stale.EvidencePlan.Requirements {
		if requirement.ID == "native-inventory" && requirement.Status != "stale" {
			t.Fatalf("stale evidence status=%q", requirement.Status)
		}
	}
}
