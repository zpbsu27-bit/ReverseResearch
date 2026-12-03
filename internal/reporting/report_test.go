package reporting

import (
	"encoding/json"
	"reverseresearch/internal/casebook"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBuildAndRenderProjectionFormats(t *testing.T) {
	c := casebook.Case{ID: "case_1", Title: "Demo", Route: "vuln-research", EngagementID: "eng_1",
		Findings: []casebook.Finding{{ID: "f1", Title: "Bounds issue", Conclusion: "observed crash", Strength: "observed", Severity: "high", CWE: []string{"CWE-787"}, EvidenceIDs: []string{"e1"}}},
		Evidence: []casebook.Evidence{{ID: "e1", Summary: "crash dump", SourceSHA256: strings.Repeat("a", 64)}},
		TTPs:     []casebook.TTP{{ID: "t1", Technique: "T1053"}},
		IOCs:     []casebook.IOC{{ID: "ioc1", Type: "domain-name", Value: "example.invalid"}},
		Unknowns: []casebook.Unknown{
			{ID: "u_open", Status: casebook.UnknownOpen},
			{ID: "u_investigating", Status: casebook.UnknownInvestigating},
			{ID: "u_blocked", Status: casebook.UnknownBlocked},
			{ID: "u_contradicted", Status: casebook.UnknownContradicted},
			{ID: "u_resolved", Status: casebook.UnknownResolved},
		},
	}
	doc, err := Build(c, strings.Repeat("b", 64), "vulnerability", "internal")
	if err != nil {
		t.Fatal(err)
	}
	if doc.TemplateVersion != 2 || doc.RendererVersion != 3 {
		t.Fatalf("report versions template=%d renderer=%d", doc.TemplateVersion, doc.RendererVersion)
	}
	if doc.Summary.Observed != 1 || doc.Summary.Findings != 1 {
		t.Fatalf("doc=%+v", doc.Summary)
	}
	if doc.Summary.Unknowns != 5 || doc.Summary.OpenUnknowns != 1 || doc.Summary.InvestigatingUnknowns != 1 || doc.Summary.BlockedUnknowns != 1 || doc.Summary.ContradictedUnknowns != 1 || doc.Summary.ResolvedUnknowns != 1 {
		t.Fatalf("unknown summary=%+v", doc.Summary)
	}
	for _, format := range SupportedFormats() {
		body, err := Render(doc, format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if len(body) == 0 {
			t.Fatalf("%s empty", format)
		}
		if format == "sarif" {
			var v map[string]any
			if err := json.Unmarshal(body, &v); err != nil {
				t.Fatal(err)
			}
			if v["version"] != "2.1.0" {
				t.Fatalf("sarif=%v", v)
			}
		}
	}
}
func TestMarkdownRendersSelectedResearchSections(t *testing.T) {
	doc := Document{
		Title:      "Research acceptance",
		Sections:   []string{"summary", "targets", "hypotheses", "unknowns", "retests", "reports", "roles", "workitems", "timeline"},
		Summary:    Summary{Targets: 1, Hypotheses: 1, Unknowns: 1, ResolvedUnknowns: 1, Retests: 1, Reports: 1},
		Targets:    []casebook.Target{{ID: "target_a", Kind: "file", Identity: "fixture.txt"}},
		Hypotheses: []casebook.Hypothesis{{ID: "h_a", Hypothesis: "fixture hypothesis", Status: casebook.HypothesisSupported}},
		Unknowns:   []casebook.Unknown{{ID: "unk_a", Revision: 2, Question: "fixture question", Domain: "fixture", Status: casebook.UnknownResolved, Resolution: "fixture resolution"}},
		Retests:    []casebook.Retest{{ID: "r_a", SubjectType: "unknown", SubjectID: "unk_a", Status: "passed", Summary: "fixture reread"}},
		Reports:    []casebook.Report{{ID: "report_a", Kind: "research", Format: "json", Revision: "r1", Status: "final"}},
		Roles:      []casebook.RoleAssignment{{ID: "role_a", Role: "lead", Status: "active"}},
		WorkItems:  []casebook.WorkItem{{ID: "wi_a", Title: "read fixture", Status: "done"}},
		Timeline:   []casebook.TimelineEntry{{ID: "tl_a", Kind: "completion", Summary: "fixture inspection complete"}},
	}
	body, err := Render(doc, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{
		"## Targets", "target_a",
		"## Hypotheses", "h_a",
		"## Unknowns", "unk_a", "fixture resolution",
		"## Retests", "r_a",
		"## Reports", "report_a",
		"## Roles", "role_a",
		"## Work Items", "wi_a",
		"## Timeline", "tl_a",
	} {
		if !strings.Contains(string(body), marker) {
			t.Fatalf("Markdown missing %q:\n%s", marker, body)
		}
	}
}

func TestFilterSectionsAcceptsCaseReportAliases(t *testing.T) {
	doc := Document{
		Targets:    []casebook.Target{{ID: "target_a", Kind: "file", Identity: "fixture.txt"}},
		Hypotheses: []casebook.Hypothesis{{ID: "h_a", Hypothesis: "fixture hypothesis", Status: casebook.HypothesisSupported}},
		Unknowns:   []casebook.Unknown{{ID: "unk_a", Revision: 2, Question: "fixture question", Domain: "fixture", Status: casebook.UnknownResolved}},
		Retests:    []casebook.Retest{{ID: "r_a", SubjectType: "unknown", SubjectID: "unk_a", Status: "passed", Summary: "fixture reread"}},
	}
	filtered, err := FilterSections(doc, []string{"executive-summary", "unknown-resolution", "hypothesis", "retest"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(filtered.Sections, ","), "hypotheses,retests,summary,unknowns"; got != want {
		t.Fatalf("normalized sections=%q want %q", got, want)
	}
	if len(filtered.Unknowns) != 1 || len(filtered.Hypotheses) != 1 || len(filtered.Retests) != 1 {
		t.Fatalf("selected research sections were not retained: %+v", filtered)
	}
	if len(filtered.Targets) != 0 {
		t.Fatalf("unselected targets were retained: %+v", filtered.Targets)
	}
}

func TestMarkdownEvidenceSummaryUsesStableSeparatorAndUnicode(t *testing.T) {
	doc := Document{
		Title:    "fixture",
		Sections: []string{"evidence"},
		Evidence: []EvidenceRef{{ID: "e1", Summary: "snow \u96ea \U0001F9EA"}},
	}
	body, err := Render(doc, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "- e1 - snow \u96ea \U0001F9EA") {
		t.Fatalf("Markdown evidence summary lost its separator or Unicode: %s", body)
	}
}

func TestMarkdownJSONSectionUsesSafeFence(t *testing.T) {
	doc := Document{
		Title:    "fence",
		Sections: []string{"unknowns"},
		Unknowns: []casebook.Unknown{{
			ID: "u1", Question: "literal " + strings.Repeat(string(rune(96)), 3) + "json \u96ea",
		}},
	}
	body, err := Render(doc, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	fence := strings.Repeat(string(rune(96)), 4)
	if !strings.Contains(string(body), fence+"json") ||
		!strings.Contains(string(body), "\n"+fence+"\n") ||
		!strings.Contains(string(body), "literal "+strings.Repeat(string(rune(96)), 3)+"json \u96ea") {
		t.Fatalf("Markdown JSON section did not choose a safe fence:\n%s", body)
	}
}

func TestMarkdownTitleCannotInjectSectionHeading(t *testing.T) {
	doc := Document{Title: "safe title\n\n## forged", Sections: []string{"summary"}}
	body, err := Render(doc, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "\n## forged\n") {
		t.Fatalf("title injected a Markdown section:\n%s", body)
	}
}

func TestMarkdownFindingConclusionCannotInjectSectionHeading(t *testing.T) {
	doc := Document{
		Title:    "fixture",
		Sections: []string{"findings"},
		Findings: []casebook.Finding{{
			ID: "f1", Title: "issue", Conclusion: "observed\n\n## forged",
		}},
	}
	body, err := Render(doc, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "\n## forged\n") {
		t.Fatalf("finding conclusion injected a Markdown section:\n%s", body)
	}
}

func TestMarkdownFindingConclusionCannotInjectBlockFormatting(t *testing.T) {
	doc := Document{
		Title:    "fixture",
		Sections: []string{"findings"},
		Findings: []casebook.Finding{
			{ID: "f_indent", Title: "indent", Conclusion: "    indented payload"},
			{ID: "f_list", Title: "list", Conclusion: "- injected list"},
			{ID: "f_rule", Title: "rule", Conclusion: "---"},
			{ID: "f_inline", Title: "inline", Conclusion: "~~literal~~ &lt;literal&gt;"},
		},
	}
	body, err := Render(doc, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	value := string(body)
	for _, marker := range []string{
		"\nindented payload\n",
		"\n\\- injected list\n",
		"\n\\-\\-\\-\n",
		"\n\\~\\~literal\\~\\~ \\&lt;literal\\&gt;\n",
	} {
		if !strings.Contains(value, marker) {
			t.Fatalf("Markdown did not preserve conclusion as inline text %q:\n%s", marker, body)
		}
	}
	for _, marker := range []string{
		"\n    indented payload\n",
		"\n- injected list\n",
		"\n---\n",
		"\n~~literal~~ &lt;literal&gt;\n",
	} {
		if strings.Contains(value, marker) {
			t.Fatalf("finding conclusion injected block formatting %q:\n%s", marker, body)
		}
	}
}

func TestHTMLRendererEscapesUntrustedMarkup(t *testing.T) {
	doc := Document{
		Title:    "<script>alert(1)</script>",
		Sections: []string{"unknowns"},
		Unknowns: []casebook.Unknown{{ID: "u1", Question: "<img src=x onerror=alert(1)>"}},
	}
	body, err := Render(doc, "html")
	if err != nil {
		t.Fatal(err)
	}
	value := string(body)
	if strings.Contains(value, "<script>") || strings.Contains(value, "<img") {
		t.Fatalf("HTML renderer emitted unescaped markup:\n%s", value)
	}
	if !strings.Contains(value, "&lt;script&gt;") || !strings.Contains(value, "\\u003cimg") {
		t.Fatalf("HTML renderer did not preserve escaped source text:\n%s", value)
	}
}

func TestBuildAndRenderEmptySelectedSectionsAsExplicitEmptyArrays(t *testing.T) {
	doc, err := Build(casebook.Case{ID: "empty", Title: "Empty"}, strings.Repeat("a", 64), "general", "internal")
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := FilterSections(doc, []string{"targets", "unknown-resolution", "retest"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := Render(filtered, "json")
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"targets", "unknowns", "retests"} {
		if decoded[key] == nil || string(decoded[key]) != "[]" {
			t.Fatalf("selected empty JSON section %q must be []: %s", key, body)
		}
	}
	markdown, err := Render(filtered, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"No targets recorded.", "No research unknowns recorded.", "No retests recorded."} {
		if !strings.Contains(string(markdown), marker) {
			t.Fatalf("Markdown missing empty-section marker %q:\n%s", marker, markdown)
		}
	}
}

func TestLargeCaseRendersConsistentlyAcrossFormats(t *testing.T) {
	const count = 1200
	unknowns := make([]casebook.Unknown, count)
	retests := make([]casebook.Retest, count)
	for i := 0; i < count; i++ {
		id := strconv.Itoa(i)
		unknowns[i] = casebook.Unknown{
			ID: "unk_" + id, Revision: 1, Question: strings.Repeat("q", 256),
			Domain: "large-fixture", Status: casebook.UnknownResolved,
		}
		retests[i] = casebook.Retest{
			ID: "retest_" + id, SubjectType: "unknown", SubjectID: unknowns[i].ID,
			Status: "passed", Summary: strings.Repeat("r", 64),
		}
	}
	doc, err := Build(casebook.Case{ID: "large", Title: "Large fixture", Unknowns: unknowns, Retests: retests},
		strings.Repeat("b", 64), "general", "internal")
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := FilterSections(doc, []string{"unknowns", "retests"})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "markdown", "html"} {
		body, err := Render(filtered, format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if len(body) < 300000 {
			t.Fatalf("%s output unexpectedly small: %d bytes", format, len(body))
		}
		if !strings.Contains(string(body), "unk_1199") || !strings.Contains(string(body), "retest_1199") {
			t.Fatalf("%s omitted the final records", format)
		}
		if format == "json" {
			var decoded Document
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatal(err)
			}
			if len(decoded.Unknowns) != count || len(decoded.Retests) != count {
				t.Fatalf("JSON record counts unknowns=%d retests=%d", len(decoded.Unknowns), len(decoded.Retests))
			}
		}
	}
}

func TestReportOmitsRawEvidenceExcerpt(t *testing.T) {
	c := casebook.Case{ID: "c", Title: "x", Evidence: []casebook.Evidence{{ID: "e", Summary: "safe", RawExcerpt: "SECRET"}}}
	doc, _ := Build(c, strings.Repeat("c", 64), "general", "internal")
	body, _ := Render(doc, "json")
	if strings.Contains(string(body), "SECRET") {
		t.Fatal("raw evidence excerpt leaked into report projection")
	}
}

func TestProjectionIdentityIgnoresGenerationTimeButTracksTemplateAndSections(t *testing.T) {
	c := casebook.Case{ID: "case_det", Title: "Deterministic", Findings: []casebook.Finding{{ID: "f1", Title: "x", Conclusion: "y", Strength: "observed"}}}
	caseSHA := strings.Repeat("d", 64)
	first, err := Build(c, caseSHA, "general", "internal")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	second, err := Build(c, caseSHA, "general", "internal")
	if err != nil {
		t.Fatal(err)
	}
	if first.GeneratedUTC == second.GeneratedUTC {
		t.Fatal("expected independent generation timestamps")
	}
	if first.ProjectionSHA256 == "" || first.ProjectionSHA256 != second.ProjectionSHA256 {
		t.Fatalf("projection identity changed across generation time: %q vs %q", first.ProjectionSHA256, second.ProjectionSHA256)
	}
	if first.TemplateID != "builtin/general" || first.TemplateVersion != TemplateVersion || first.RendererVersion != RendererVersion {
		t.Fatalf("template metadata=%+v", first)
	}
	filtered, err := FilterSections(first, []string{"summary"})
	if err != nil {
		t.Fatal(err)
	}
	if filtered.ProjectionSHA256 == first.ProjectionSHA256 {
		t.Fatal("section selection did not change projection identity")
	}
}
