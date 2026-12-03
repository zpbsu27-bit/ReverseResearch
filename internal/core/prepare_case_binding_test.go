package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reverseresearch/internal/casebook"
)

func TestPrepareDoesNotReuseCaseWithMultipleSHA256Artifacts(t *testing.T) {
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
	identity, err := service.Identify(target)
	if err != nil {
		t.Fatal(err)
	}
	value, err := service.cases.Create(casebook.CreateRequest{
		Title: "Ambiguous target evidence-plan test", Route: "pe-static",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sha := range []string{identity.SHA256, strings.Repeat("b", 64)} {
		if _, err := service.cases.AddArtifact(value.ID, casebook.ArtifactRequest{
			Kind: "binary", Identity: sha, SHA256: sha, Size: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}

	prepared, err := service.PrepareWithOptions(PrepareOptions{
		Task: "inspect native PE sections and imports", TargetPath: target, CaseID: value.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if prepared.EvidencePlan == nil || prepared.EvidencePlan.Case.Status != "artifact_binding_required" {
		t.Fatalf("multi-target Case evidence must not be reused: %+v", prepared.EvidencePlan)
	}
	for _, requirement := range prepared.EvidencePlan.Requirements {
		if requirement.ID == "native-inventory" && requirement.Status != "missing" {
			t.Fatalf("ambiguous Case unexpectedly satisfied native inventory: %+v", requirement)
		}
	}
}
