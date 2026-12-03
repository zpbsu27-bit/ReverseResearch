package casebook

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAddEvidenceAtRevisionRejectsStaleCaseAndSource(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	value, err := store.Create(CreateRequest{Title: "revision fence", Route: "pe-static"})
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "target.bin")
	if err := os.WriteFile(source, []byte("target-v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	sourceSHA, sourceSize, err := fingerprintSource(source)
	if err != nil {
		t.Fatal(err)
	}
	_, initialRevision, err := store.Snapshot(value.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddArtifact(value.ID, ArtifactRequest{
		Kind: "binary", Identity: "sha256:" + sourceSHA, Source: source,
		SHA256: sourceSHA, Size: sourceSize,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddEvidenceAtRevision(value.ID, initialRevision, sourceSHA, EvidenceRequest{
		Summary: "must not attach to a changed Case", Kind: "go-build-info",
		SourcePath: source, Confidence: "observed", Authority: "original-files", Coverage: "complete",
	}); err == nil {
		t.Fatal("evidence write accepted a stale Case revision")
	}
	current, currentRevision, err := store.Snapshot(value.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(current.Evidence) != 0 {
		t.Fatalf("stale Case write mutated evidence: %+v", current.Evidence)
	}
	if err := os.WriteFile(source, []byte("target-v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddEvidenceAtRevision(value.ID, currentRevision, sourceSHA, EvidenceRequest{
		Summary: "must not bind changed target bytes", Kind: "go-build-info",
		SourcePath: source, Confidence: "observed", Authority: "original-files", Coverage: "complete",
	}); err == nil {
		t.Fatal("evidence write accepted a changed source SHA-256")
	}
	current, _, err = store.Snapshot(value.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(current.Evidence) != 0 {
		t.Fatalf("changed source write mutated evidence: %+v", current.Evidence)
	}
}

func TestAddEvidenceAtRevisionCommitsCurrentCaseAndSource(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	value, err := store.Create(CreateRequest{Title: "revision fence success", Route: "pe-static"})
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "target.bin")
	if err := os.WriteFile(source, []byte("target-current"), 0o600); err != nil {
		t.Fatal(err)
	}
	sourceSHA, sourceSize, err := fingerprintSource(source)
	if err != nil {
		t.Fatal(err)
	}
	_, revision, err := store.Snapshot(value.ID)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := store.AddEvidenceAtRevision(value.ID, revision, sourceSHA, EvidenceRequest{
		Summary: "current source-bound evidence", Kind: "go-build-info",
		SourcePath: source, Confidence: "observed", Authority: "original-files", Coverage: "complete",
	})
	if err != nil {
		t.Fatal(err)
	}
	if evidence.ID == "" || evidence.SourceSHA256 != sourceSHA || evidence.SourceSize != sourceSize {
		t.Fatalf("committed evidence=%+v", evidence)
	}
}
