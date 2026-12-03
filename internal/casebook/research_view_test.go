package casebook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResearchViewIsCanonicalAndDoesNotAcceptCompletion(t *testing.T) {
	root := t.TempDir()
	s, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Create(CreateRequest{Title: "feature", Targets: []Target{{ID: "target_a", Identity: "build-a"}, {ID: "target_b", Identity: "build-b"}}})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "evidence")
	os.WriteFile(p, []byte("before"), 0o600)
	e, err := s.AddEvidence(c.ID, EvidenceRequest{Summary: "declared feature", SourcePath: p})
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.AddFinding(c.ID, FindingRequest{Title: "same-name", Conclusion: "candidate", Strength: "inferred", EvidenceIDs: []string{e.ID}})
	if err != nil {
		t.Fatal(err)
	}
	_, before, err := s.Snapshot(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.ResearchView(c.ID, ResearchViewOptions{FindingID: f.ID, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := s.Snapshot(c.ID)
	if before != after || v.CaseSHA256 != before || v.CompletionAccepted || v.CoverageComplete || len(v.Targets) != 2 || !v.Verification.Valid {
		t.Fatalf("view %+v", v)
	}
	if _, err := s.ResearchView(c.ID, ResearchViewOptions{FindingID: "same-name"}); err == nil {
		t.Fatal("text matched a function identity")
	}
	if _, err := s.ResearchView(c.ID, ResearchViewOptions{ExpectedSHA256: strings.Repeat("0", 64)}); err == nil {
		t.Fatal("accepted old Case snapshot")
	}
	os.WriteFile(p, []byte("changed"), 0o600)
	v, err = s.ResearchView(c.ID, ResearchViewOptions{})
	if err != nil || v.Verification.Valid {
		t.Fatalf("stale evidence accepted %+v %v", v, err)
	}
	_, after, _ = s.Snapshot(c.ID)
	if after != before {
		t.Fatal("view rewrote canonical Case")
	}
}

func TestResearchViewProjectsUnknownProbesAndFilters(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	caseValue, err := store.Create(CreateRequest{Title: "unknown projection and filters", Route: "native-static"})
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := store.AddEvidence(caseValue.ID, EvidenceRequest{Summary: "controlled branch trace", Kind: "runtime"})
	if err != nil {
		t.Fatal(err)
	}

	fixtures := []struct {
		question string
		domain   string
		severity string
		status   UnknownStatus
		probe    string
	}{
		{question: "open runtime question", domain: "runtime", severity: "high", status: UnknownOpen, probe: "capture runtime module list"},
		{question: "investigating runtime question", domain: "runtime", severity: "medium", status: UnknownInvestigating, probe: "inspect package bindings"},
		{question: "blocked network question", domain: "network", severity: "critical", status: UnknownBlocked, probe: "obtain a network trace"},
		{question: "contradicted runtime question", domain: "runtime", severity: "high", status: UnknownContradicted, probe: "repeat with a negative control"},
		{question: "resolved network question", domain: "network", severity: "high", status: UnknownResolved, probe: "verify the resolved route"},
	}
	ids := make(map[string]string, len(fixtures))
	for _, fixture := range fixtures {
		unknown, err := store.AddUnknown(caseValue.ID, UnknownRequest{
			Question: fixture.question, Domain: fixture.domain, Severity: fixture.severity,
			Probes: []string{fixture.probe},
		})
		if err != nil {
			t.Fatal(err)
		}
		ids[fixture.question] = unknown.ID
		if fixture.status == UnknownOpen {
			continue
		}
		request := UnknownUpdateRequest{BasedOnRevision: unknown.Revision, Status: &fixture.status}
		switch fixture.status {
		case UnknownResolved:
			resolution := "The controlled trace confirmed the route."
			evidenceFor := []string{evidence.ID}
			request.Resolution = &resolution
			request.EvidenceFor = &evidenceFor
		case UnknownContradicted:
			resolution := "The negative control disproved the proposed route."
			evidenceAgainst := []string{evidence.ID}
			request.Resolution = &resolution
			request.EvidenceAgainst = &evidenceAgainst
		}
		if _, err := store.UpdateUnknown(caseValue.ID, unknown.ID, request); err != nil {
			t.Fatalf("update %s: %v", fixture.question, err)
		}
	}

	all, err := store.ResearchView(caseValue.ID, ResearchViewOptions{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if all.Progress.OpenUnknowns != 1 || all.Progress.InvestigatingUnknowns != 1 ||
		all.Progress.BlockedUnknowns != 1 || all.Progress.ContradictedUnknowns != 1 ||
		all.Progress.ResolvedUnknowns != 1 {
		t.Fatalf("all five unknown statuses must be counted: %+v", all.Progress)
	}
	for _, item := range all.Items {
		if item.Kind == "unknown" && item.ID == ids["open runtime question"] {
			if len(item.Probes) != 1 || item.Probes[0] != "capture runtime module list" {
				t.Fatalf("planned probes missing from ResearchView: %+v", item)
			}
		}
	}

	filters := []struct {
		name    string
		options ResearchViewOptions
		want    map[string]bool
	}{
		{
			name:    "status",
			options: ResearchViewOptions{UnknownStatus: "BLOCKED", Limit: 50},
			want:    map[string]bool{ids["blocked network question"]: true},
		},
		{
			name:    "domain",
			options: ResearchViewOptions{UnknownDomain: " RUNTIME ", Limit: 50},
			want: map[string]bool{
				ids["open runtime question"]:          true,
				ids["investigating runtime question"]: true,
				ids["contradicted runtime question"]:  true,
			},
		},
		{
			name:    "severity",
			options: ResearchViewOptions{UnknownSeverity: "HIGH", Limit: 50},
			want: map[string]bool{
				ids["open runtime question"]:         true,
				ids["contradicted runtime question"]: true,
				ids["resolved network question"]:     true,
			},
		},
		{
			name:    "combined",
			options: ResearchViewOptions{UnknownStatus: "blocked", UnknownDomain: "network", UnknownSeverity: "critical", Limit: 50},
			want:    map[string]bool{ids["blocked network question"]: true},
		},
	}
	for _, filter := range filters {
		t.Run(filter.name, func(t *testing.T) {
			view, err := store.ResearchView(caseValue.ID, filter.options)
			if err != nil {
				t.Fatal(err)
			}
			got := make(map[string]bool)
			evidenceVisible := false
			for _, item := range view.Items {
				if item.Kind == "unknown" {
					got[item.ID] = true
				}
				if item.Kind == "evidence" && item.ID == evidence.ID {
					evidenceVisible = true
				}
			}
			if len(got) != len(filter.want) {
				t.Fatalf("unknown filter returned %d unknowns, want %d: %+v", len(got), len(filter.want), got)
			}
			for id := range filter.want {
				if !got[id] {
					t.Fatalf("unknown %q missing from filtered view: %+v", id, got)
				}
			}
			if !evidenceVisible {
				t.Fatal("Unknown filters must retain non-Unknown graph nodes")
			}
			if view.Progress != all.Progress {
				t.Fatalf("filters must not change Case-wide progress totals: got %+v want %+v", view.Progress, all.Progress)
			}
		})
	}

	if _, err := store.ResearchView(caseValue.ID, ResearchViewOptions{UnknownStatus: "not-a-status"}); err == nil {
		t.Fatal("accepted invalid Unknown status filter")
	}
	if _, err := store.ResearchView(caseValue.ID, ResearchViewOptions{UnknownSeverity: "urgent"}); err == nil {
		t.Fatal("accepted invalid Unknown severity filter")
	}
	if _, err := store.ResearchView(caseValue.ID, ResearchViewOptions{UnknownDomain: strings.Repeat("d", 129)}); err == nil {
		t.Fatal("accepted overlong Unknown domain filter")
	}
}
