package casebook

import (
	"strings"
	"testing"
)

func TestUnknownLifecycleRevisionFenceAndResearchProjection(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := store.Create(CreateRequest{Title: "unknown lifecycle", Route: "native-static"})
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := store.AddEvidence(c.ID, EvidenceRequest{Summary: "controlled module-load trace", Kind: "runtime"})
	if err != nil {
		t.Fatal(err)
	}

	unknown, err := store.AddUnknown(c.ID, UnknownRequest{
		Question: " Does this build load the native addon? ",
		Domain:   " Application-Runtime ",
		Severity: "HIGH",
		Probes:   []string{"inspect package bindings", "inspect package bindings"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if unknown.ID == "" || unknown.Revision != 1 || unknown.Status != UnknownOpen {
		t.Fatalf("unknown=%+v", unknown)
	}
	if unknown.Domain != "application-runtime" || unknown.Severity != "high" || len(unknown.Probes) != 1 {
		t.Fatalf("unknown normalization=%+v", unknown)
	}

	investigating := UnknownInvestigating
	probes := []string{"capture a controlled module-load trace"}
	updated, err := store.UpdateUnknown(c.ID, unknown.ID, UnknownUpdateRequest{
		BasedOnRevision: 1, Status: &investigating, Probes: &probes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Revision != 2 || updated.Status != UnknownInvestigating {
		t.Fatalf("updated=%+v", updated)
	}

	blocked := UnknownBlocked
	if _, err := store.UpdateUnknown(c.ID, unknown.ID, UnknownUpdateRequest{
		BasedOnRevision: 1, Status: &blocked,
	}); err == nil || !strings.Contains(err.Error(), "revision conflict") {
		t.Fatalf("stale revision error=%v", err)
	}

	resolved := UnknownResolved
	resolution := "The controlled trace confirmed the addon is loaded."
	if _, err := store.UpdateUnknown(c.ID, unknown.ID, UnknownUpdateRequest{
		BasedOnRevision: 2, Status: &resolved, Resolution: &resolution,
	}); err == nil || !strings.Contains(err.Error(), "evidence_for") {
		t.Fatalf("resolved without evidence error=%v", err)
	}
	evidenceFor := []string{evidence.ID}
	final, err := store.UpdateUnknown(c.ID, unknown.ID, UnknownUpdateRequest{
		BasedOnRevision: 2, Status: &resolved, Resolution: &resolution, EvidenceFor: &evidenceFor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if final.Revision != 3 || final.Status != UnknownResolved || final.Resolution == "" {
		t.Fatalf("final=%+v", final)
	}

	if _, err := store.AddRetest(c.ID, RetestRequest{
		SubjectType: "unknown", SubjectID: unknown.ID, Status: "resolved",
		Summary: "independent controlled retest", EvidenceIDs: []string{evidence.ID},
	}); err != nil {
		t.Fatalf("unknown should be a valid retest subject: %v", err)
	}

	verification, err := store.Verify(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !verification.Valid {
		t.Fatalf("verification=%+v", verification)
	}
	view, err := store.ResearchView(c.ID, ResearchViewOptions{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if view.Progress.ResolvedUnknowns != 1 {
		t.Fatalf("progress=%+v", view.Progress)
	}
	found := false
	for _, item := range view.Items {
		if item.ID == unknown.ID {
			found = item.Kind == "unknown" && item.Status == string(UnknownResolved) &&
				item.Domain == "application-runtime" && item.Severity == "high" && item.Revision == 3
			if len(item.Links) != 1 || item.Links[0].Relation != "supports" || item.Links[0].TargetID != evidence.ID {
				t.Fatalf("unknown links=%+v", item.Links)
			}
		}
	}
	if !found {
		t.Fatalf("unknown not found in research view: %+v", view.Items)
	}
}

func TestUnknownRejectsInvalidEvidenceAndTerminalOutcomes(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := store.Create(CreateRequest{Title: "unknown validation", Route: "native-static"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddUnknown(c.ID, UnknownRequest{
		Question: "Which branch is taken?", Domain: "control-flow",
		EvidenceFor: []string{"e_missing"},
	}); err == nil || !strings.Contains(err.Error(), "unknown evidence") {
		t.Fatalf("unknown evidence error=%v", err)
	}
	unknown, err := store.AddUnknown(c.ID, UnknownRequest{Question: "Which branch is taken?", Domain: "control-flow"})
	if err != nil {
		t.Fatal(err)
	}
	resolved := UnknownResolved
	resolution := "branch identified"
	if _, err := store.UpdateUnknown(c.ID, unknown.ID, UnknownUpdateRequest{
		BasedOnRevision: 1, Status: &resolved, Resolution: &resolution,
	}); err == nil || !strings.Contains(err.Error(), "evidence_for") {
		t.Fatalf("resolved outcome without evidence error=%v", err)
	}
	contradicted := UnknownContradicted
	if _, err := store.UpdateUnknown(c.ID, unknown.ID, UnknownUpdateRequest{
		BasedOnRevision: 1, Status: &contradicted, Resolution: &resolution,
	}); err == nil || !strings.Contains(err.Error(), "evidence_against") {
		t.Fatalf("contradicted outcome without evidence error=%v", err)
	}
}

func TestVerifyRejectsUnknownEvidenceReferencesAndReviewWarnsOpenUnknown(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := store.Create(CreateRequest{Title: "unknown integrity", Route: "native-static"})
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := store.AddUnknown(c.ID, UnknownRequest{Question: "Is a runtime path reachable?", Domain: "runtime"})
	if err != nil {
		t.Fatal(err)
	}
	review, err := store.Review(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundWarning := false
	for _, warning := range review.Warnings {
		if warning.Code == "unknown_open" && warning.ObjectID == unknown.ID {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("review omitted open unknown warning: %+v", review.Warnings)
	}

	corrupt, err := store.Get(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	corrupt.Unknowns[0].EvidenceFor = []string{"e_missing"}
	if err := store.save(corrupt); err != nil {
		t.Fatal(err)
	}
	verification, err := store.Verify(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundIssue := false
	for _, issue := range verification.Issues {
		if issue.Code == "unknown_evidence" && issue.ObjectID == unknown.ID {
			foundIssue = true
		}
	}
	if verification.Valid || !foundIssue {
		t.Fatalf("verification=%+v", verification)
	}
}

func TestUnknownContradictedOutcomeRequiresAndAcceptsNegativeEvidence(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	caseValue, err := store.Create(CreateRequest{Title: "contradicted unknown", Route: "native-static"})
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := store.AddEvidence(caseValue.ID, EvidenceRequest{Summary: "negative control trace", Kind: "runtime"})
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := store.AddUnknown(caseValue.ID, UnknownRequest{Question: "Does the branch execute?", Domain: "control-flow"})
	if err != nil {
		t.Fatal(err)
	}
	status := UnknownContradicted
	resolution := "The negative control disproved the branch reachability claim."
	if _, err := store.UpdateUnknown(caseValue.ID, unknown.ID, UnknownUpdateRequest{
		BasedOnRevision: 1, Status: &status, Resolution: &resolution,
	}); err == nil || !strings.Contains(err.Error(), "evidence_against") {
		t.Fatalf("contradicted outcome without negative evidence error=%v", err)
	}
	evidenceAgainst := []string{evidence.ID}
	updated, err := store.UpdateUnknown(caseValue.ID, unknown.ID, UnknownUpdateRequest{
		BasedOnRevision: 1, Status: &status, Resolution: &resolution, EvidenceAgainst: &evidenceAgainst,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != UnknownContradicted || updated.Revision != 2 || len(updated.EvidenceAgainst) != 1 {
		t.Fatalf("contradicted unknown=%+v", updated)
	}
	if _, err := store.AddRetest(caseValue.ID, RetestRequest{
		SubjectType: "unknown", SubjectID: unknown.ID, Status: "resolved",
		Summary: "independent negative-control retest", EvidenceIDs: []string{evidence.ID},
	}); err != nil {
		t.Fatalf("contradicted unknown should remain a valid retest subject: %v", err)
	}
	verification, err := store.Verify(caseValue.ID)
	if err != nil || !verification.Valid {
		t.Fatalf("verification=%+v err=%v", verification, err)
	}
	view, err := store.ResearchView(caseValue.ID, ResearchViewOptions{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if view.Progress.ContradictedUnknowns != 1 {
		t.Fatalf("contradicted status not counted: %+v", view.Progress)
	}
	foundContradicted := false
	for _, item := range view.Items {
		if item.ID == unknown.ID && item.Kind == "unknown" {
			foundContradicted = true
			if len(item.Links) != 1 || item.Links[0].Relation != "contradicts" || item.Links[0].TargetID != evidence.ID {
				t.Fatalf("contradicted evidence link=%+v", item.Links)
			}
		}
	}
	if !foundContradicted {
		t.Fatal("ResearchView omitted contradicted Unknown")
	}
	review, err := store.Review(caseValue.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, warning := range review.Warnings {
		if warning.ObjectID == unknown.ID {
			t.Fatalf("closed contradicted Unknown still has an open-state warning: %+v", warning)
		}
	}
}
