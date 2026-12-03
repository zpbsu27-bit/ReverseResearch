package reporting

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"reverseresearch/internal/casebook"
)

const (
	TemplateVersion = 2
	RendererVersion = 3
)

type Document struct {
	SchemaVersion    int                       `json:"schema_version"`
	TemplateID       string                    `json:"template_id"`
	TemplateVersion  int                       `json:"template_version"`
	RendererVersion  int                       `json:"renderer_version"`
	ProjectionSHA256 string                    `json:"projection_sha256"`
	Profile          string                    `json:"profile"`
	Classification   string                    `json:"classification"`
	CaseID           string                    `json:"case_id"`
	CaseSHA256       string                    `json:"case_sha256"`
	Title            string                    `json:"title"`
	Route            string                    `json:"route,omitempty"`
	EngagementID     string                    `json:"engagement_id,omitempty"`
	GeneratedUTC     string                    `json:"generated_utc"`
	Sections         []string                  `json:"sections,omitempty"`
	Summary          Summary                   `json:"summary"`
	Targets          []casebook.Target         `json:"targets,omitempty"`
	Artifacts        []casebook.Artifact       `json:"artifacts,omitempty"`
	Observations     []casebook.Observation    `json:"observations,omitempty"`
	Hypotheses       []casebook.Hypothesis     `json:"hypotheses,omitempty"`
	Unknowns         []casebook.Unknown        `json:"unknowns,omitempty"`
	Paths            []casebook.ResearchPath   `json:"paths,omitempty"`
	Vulnerabilities  []casebook.Vulnerability  `json:"vulnerabilities,omitempty"`
	Findings         []casebook.Finding        `json:"findings,omitempty"`
	Evidence         []EvidenceRef             `json:"evidence,omitempty"`
	IOCs             []casebook.IOC            `json:"iocs,omitempty"`
	TTPs             []casebook.TTP            `json:"ttps,omitempty"`
	Detections       []casebook.Detection      `json:"detections,omitempty"`
	Mitigations      []casebook.Mitigation     `json:"mitigations,omitempty"`
	Retests          []casebook.Retest         `json:"retests,omitempty"`
	Reports          []casebook.Report         `json:"reports,omitempty"`
	Roles            []casebook.RoleAssignment `json:"roles,omitempty"`
	WorkItems        []casebook.WorkItem       `json:"workitems,omitempty"`
	Timeline         []casebook.TimelineEntry  `json:"timeline,omitempty"`
}

func (d Document) MarshalJSON() ([]byte, error) {
	type plainDocument Document
	body, err := json.Marshal(plainDocument(d))
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, err
	}
	selected := []struct {
		section string
		field   string
	}{
		{"targets", "targets"},
		{"artifacts", "artifacts"},
		{"observations", "observations"},
		{"hypotheses", "hypotheses"},
		{"unknowns", "unknowns"},
		{"paths", "paths"},
		{"vulnerabilities", "vulnerabilities"},
		{"findings", "findings"},
		{"evidence", "evidence"},
		{"iocs", "iocs"},
		{"ttps", "ttps"},
		{"detections", "detections"},
		{"mitigations", "mitigations"},
		{"retests", "retests"},
		{"reports", "reports"},
		{"roles", "roles"},
		{"workitems", "workitems"},
		{"timeline", "timeline"},
	}
	for _, item := range selected {
		if d.Includes(item.section) {
			if _, exists := fields[item.field]; !exists {
				fields[item.field] = json.RawMessage("[]")
			}
		}
	}
	return json.Marshal(fields)
}

type Summary struct {
	Targets               int `json:"targets"`
	Findings              int `json:"findings"`
	Observed              int `json:"observed"`
	Inferred              int `json:"inferred"`
	Unverified            int `json:"unverified"`
	Evidence              int `json:"evidence"`
	Detections            int `json:"detections"`
	ValidatedDetections   int `json:"validated_detections"`
	Retests               int `json:"retests"`
	Artifacts             int `json:"artifacts"`
	Hypotheses            int `json:"hypotheses"`
	Unknowns              int `json:"unknowns"`
	OpenUnknowns          int `json:"open_unknowns"`
	InvestigatingUnknowns int `json:"investigating_unknowns"`
	BlockedUnknowns       int `json:"blocked_unknowns"`
	ContradictedUnknowns  int `json:"contradicted_unknowns"`
	ResolvedUnknowns      int `json:"resolved_unknowns"`
	AttackPaths           int `json:"attack_paths"`
	TTPs                  int `json:"ttps"`
	Reports               int `json:"reports"`
	OpenWorkItems         int `json:"open_workitems"`
}
type EvidenceRef struct {
	ID           string `json:"id"`
	Summary      string `json:"summary"`
	Kind         string `json:"kind,omitempty"`
	SourceSHA256 string `json:"source_sha256,omitempty"`
	ObservedAt   string `json:"observed_at,omitempty"`
}

func Build(c casebook.Case, caseSHA, profile, classification string) (Document, error) {
	caseSHA = strings.ToLower(strings.TrimSpace(caseSHA))
	profile = strings.ToLower(strings.TrimSpace(profile))
	classification = strings.TrimSpace(classification)
	if len(caseSHA) != 64 {
		return Document{}, errors.New("case_sha256 must be 64 hexadecimal characters")
	}
	if _, err := hex.DecodeString(caseSHA); err != nil {
		return Document{}, errors.New("case_sha256 must be hexadecimal")
	}
	switch profile {
	case "reverse", "vulnerability", "red-team", "blue-detection", "malware", "dfir", "general":
	default:
		return Document{}, fmt.Errorf("unsupported report profile %q", profile)
	}
	if classification == "" {
		classification = "internal"
	}
	doc := Document{
		SchemaVersion: 1, TemplateID: "builtin/" + profile,
		TemplateVersion: TemplateVersion, RendererVersion: RendererVersion,
		Profile: profile, Classification: classification, CaseID: c.ID,
		CaseSHA256: caseSHA, Title: c.Title, Route: c.Route, EngagementID: c.EngagementID,
		GeneratedUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Targets:      nonNilSlice(c.Targets), Artifacts: nonNilSlice(c.Artifacts),
		Observations: nonNilSlice(c.Observations), Hypotheses: nonNilSlice(c.Hypotheses),
		Unknowns: nonNilSlice(c.Unknowns), Paths: nonNilSlice(c.Paths),
		Vulnerabilities: nonNilSlice(c.Vulnerabilities), Findings: nonNilSlice(c.Findings),
		Evidence: []EvidenceRef{}, IOCs: nonNilSlice(c.IOCs), TTPs: nonNilSlice(c.TTPs),
		Detections: nonNilSlice(c.Detections), Mitigations: nonNilSlice(c.Mitigations),
		Retests: nonNilSlice(c.Retests), Reports: nonNilSlice(c.Reports),
		Roles: nonNilSlice(c.Roles), WorkItems: nonNilSlice(c.WorkItems),
		Timeline: nonNilSlice(c.Timeline),
	}
	for _, e := range c.Evidence {
		doc.Evidence = append(doc.Evidence, EvidenceRef{ID: e.ID, Summary: e.Summary, Kind: e.Kind, SourceSHA256: e.SourceSHA256, ObservedAt: e.ObservedAt})
	}
	doc.Summary.Targets = len(c.Targets)
	doc.Summary.Findings = len(c.Findings)
	doc.Summary.Evidence = len(c.Evidence)
	doc.Summary.Detections = len(c.Detections)
	doc.Summary.Retests = len(c.Retests)
	doc.Summary.Artifacts = len(c.Artifacts)
	doc.Summary.Hypotheses = len(c.Hypotheses)
	doc.Summary.AttackPaths = len(c.Paths)
	doc.Summary.TTPs = len(c.TTPs)
	doc.Summary.Reports = len(c.Reports)
	doc.Summary.Unknowns = len(c.Unknowns)
	for _, unknown := range c.Unknowns {
		switch unknown.Status {
		case casebook.UnknownOpen:
			doc.Summary.OpenUnknowns++
		case casebook.UnknownInvestigating:
			doc.Summary.InvestigatingUnknowns++
		case casebook.UnknownBlocked:
			doc.Summary.BlockedUnknowns++
		case casebook.UnknownContradicted:
			doc.Summary.ContradictedUnknowns++
		case casebook.UnknownResolved:
			doc.Summary.ResolvedUnknowns++
		}
	}
	for _, item := range c.WorkItems {
		if item.Status != "done" && item.Status != "cancelled" {
			doc.Summary.OpenWorkItems++
		}
	}
	for _, f := range c.Findings {
		switch strings.ToLower(f.Strength) {
		case "observed":
			doc.Summary.Observed++
		case "inferred":
			doc.Summary.Inferred++
		default:
			doc.Summary.Unverified++
		}
	}
	for _, d := range c.Detections {
		if d.Validated {
			doc.Summary.ValidatedDetections++
		}
	}
	refreshProjectionIdentity(&doc)
	return doc, nil
}

func nonNilSlice[T any](value []T) []T {
	if value == nil {
		return []T{}
	}
	return value
}

func refreshProjectionIdentity(doc *Document) {
	copyDoc := *doc
	copyDoc.GeneratedUTC = ""
	copyDoc.ProjectionSHA256 = ""
	body, _ := json.Marshal(copyDoc)
	sum := sha256.Sum256(body)
	doc.ProjectionSHA256 = hex.EncodeToString(sum[:])
}

func Render(doc Document, format string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		b, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(b, '\n'), nil
	case "markdown", "md":
		return renderMarkdown(doc), nil
	case "html":
		return renderHTML(doc), nil
	case "sarif":
		return renderSARIF(doc)
	case "stix":
		return renderSTIX(doc)
	default:
		return nil, fmt.Errorf("unsupported report format %q", format)
	}
}
func renderMarkdown(d Document) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# %s\n\n", markdownInline(d.Title))
	fmt.Fprintf(&b, "- Profile: %s\n- Classification: %s\n- Template: %s v%d\n- Renderer: v%d\n- Projection SHA-256: %s\n- Case: %s\n- Case SHA-256: %s\n", markdownInline(d.Profile), markdownInline(d.Classification), markdownInline(d.TemplateID), d.TemplateVersion, d.RendererVersion, d.ProjectionSHA256, markdownInline(d.CaseID), d.CaseSHA256)
	if d.EngagementID != "" {
		fmt.Fprintf(&b, "- Engagement: %s\n", markdownInline(d.EngagementID))
	}
	if d.Includes("summary") {
		fmt.Fprintf(&b, "\n## Summary\n\nTargets: %d; Findings: %d (observed %d, inferred %d, unverified %d); Evidence: %d; Unknowns: %d (open %d, investigating %d, blocked %d, contradicted %d, resolved %d); Validated detections: %d/%d; Retests: %d.\n", d.Summary.Targets, d.Summary.Findings, d.Summary.Observed, d.Summary.Inferred, d.Summary.Unverified, d.Summary.Evidence, d.Summary.Unknowns, d.Summary.OpenUnknowns, d.Summary.InvestigatingUnknowns, d.Summary.BlockedUnknowns, d.Summary.ContradictedUnknowns, d.Summary.ResolvedUnknowns, d.Summary.ValidatedDetections, d.Summary.Detections, d.Summary.Retests)
	}
	if d.Includes("targets") {
		appendJSONSection(&b, "Targets", "No targets recorded.", d.Targets, len(d.Targets))
	}
	if d.Includes("findings") {
		fmt.Fprintln(&b, "\n## Findings")
		if len(d.Findings) == 0 {
			fmt.Fprintln(&b, "\nNo findings recorded.")
		}
		for _, f := range d.Findings {
			fmt.Fprintf(&b, "\n### %s\n\n- ID: %s\n- Strength: %s\n- Severity: %s\n\n%s\n", markdownInline(f.Title), markdownInline(f.ID), markdownInline(f.Strength), markdownInline(f.Severity), markdownInline(f.Conclusion))
		}
	}
	if d.Includes("evidence") {
		fmt.Fprintln(&b, "\n## Evidence")
		if len(d.Evidence) == 0 {
			fmt.Fprintln(&b, "\nNo evidence recorded.")
		}
		for _, e := range d.Evidence {
			fmt.Fprintf(&b, "\n- %s - %s", markdownInline(e.ID), markdownInline(e.Summary))
			if e.SourceSHA256 != "" {
				fmt.Fprintf(&b, " (sha256:%s)", e.SourceSHA256)
			}
			fmt.Fprintln(&b)
		}
	}
	if d.Includes("artifacts") {
		appendJSONSection(&b, "Artifacts", "No artifacts recorded.", d.Artifacts, len(d.Artifacts))
	}
	if d.Includes("observations") {
		appendJSONSection(&b, "Observations", "No observations recorded.", d.Observations, len(d.Observations))
	}
	if d.Includes("hypotheses") {
		appendJSONSection(&b, "Hypotheses", "No hypotheses recorded.", d.Hypotheses, len(d.Hypotheses))
	}
	if d.Includes("unknowns") {
		appendJSONSection(&b, "Unknowns", "No research unknowns recorded.", d.Unknowns, len(d.Unknowns))
	}
	if d.Includes("paths") {
		appendJSONSection(&b, "Paths", "No research paths recorded.", d.Paths, len(d.Paths))
	}
	if d.Includes("vulnerabilities") {
		appendJSONSection(&b, "Vulnerabilities", "No vulnerabilities recorded.", d.Vulnerabilities, len(d.Vulnerabilities))
	}
	if d.Includes("iocs") {
		appendJSONSection(&b, "IOCs", "No IOCs recorded.", d.IOCs, len(d.IOCs))
	}
	if d.Includes("ttps") {
		appendJSONSection(&b, "TTPs", "No TTPs recorded.", d.TTPs, len(d.TTPs))
	}
	if d.Includes("detections") {
		appendJSONSection(&b, "Detections", "No detections recorded.", d.Detections, len(d.Detections))
	}
	if d.Includes("mitigations") {
		appendJSONSection(&b, "Mitigations", "No mitigations recorded.", d.Mitigations, len(d.Mitigations))
	}
	if d.Includes("retests") {
		appendJSONSection(&b, "Retests", "No retests recorded.", d.Retests, len(d.Retests))
	}
	if d.Includes("reports") {
		appendJSONSection(&b, "Reports", "No reports recorded.", d.Reports, len(d.Reports))
	}
	if d.Includes("roles") {
		appendJSONSection(&b, "Roles", "No roles recorded.", d.Roles, len(d.Roles))
	}
	if d.Includes("workitems") {
		appendJSONSection(&b, "Work Items", "No work items recorded.", d.WorkItems, len(d.WorkItems))
	}
	if d.Includes("timeline") {
		appendJSONSection(&b, "Timeline", "No timeline entries recorded.", d.Timeline, len(d.Timeline))
	}
	return b.Bytes()
}

func appendJSONSection(b *bytes.Buffer, title, emptyMessage string, value any, count int) {
	fmt.Fprintf(b, "\n## %s\n\n", title)
	if count == 0 {
		fmt.Fprintln(b, emptyMessage)
		return
	}
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		fmt.Fprintf(b, "Unable to render section: %v\n", err)
		return
	}
	fence := markdownCodeFence(body)
	fmt.Fprintf(b, "\n%sjson\n", fence)
	b.Write(body)
	fmt.Fprintf(b, "\n%s\n", fence)
}

func markdownCodeFence(body []byte) string {
	longest, current := 0, 0
	for _, value := range body {
		if value == 96 {
			current++
			if current > longest {
				longest = current
			}
		} else {
			current = 0
		}
	}
	length := 3
	if longest >= length {
		length = longest + 1
	}
	return strings.Repeat(string(rune(96)), length)
}

func markdownInline(value string) string {
	value = strings.Join(strings.Fields(value), " ")
	var out strings.Builder
	for _, r := range value {
		if r == 96 || strings.ContainsRune("\\*_{}[]()#+.!|<>-&~", r) {
			out.WriteRune('\\')
		}
		out.WriteRune(r)
	}
	return out.String()
}

func renderHTML(d Document) []byte {
	md := string(renderMarkdown(d))
	return []byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>" + html.EscapeString(d.Title) + "</title></head><body><pre>" + html.EscapeString(md) + "</pre></body></html>\n")
}
func renderSARIF(d Document) ([]byte, error) {
	type result struct {
		RuleID     string            `json:"ruleId,omitempty"`
		Level      string            `json:"level,omitempty"`
		Message    map[string]string `json:"message"`
		Properties map[string]any    `json:"properties,omitempty"`
	}
	results := []result{}
	for _, f := range d.Findings {
		rule := f.Category
		if len(f.CWE) > 0 {
			rule = f.CWE[0]
		}
		if rule == "" {
			rule = "ReverseResearch.Finding"
		}
		level := "warning"
		switch strings.ToLower(f.Severity) {
		case "critical", "high":
			level = "error"
		case "informational", "info":
			level = "note"
		}
		results = append(results, result{RuleID: rule, Level: level, Message: map[string]string{"text": f.Title + ": " + f.Conclusion}, Properties: map[string]any{"finding_id": f.ID, "strength": f.Strength, "evidence_ids": f.EvidenceIDs}})
	}
	root := map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "ReverseResearch", "informationUri": "project:ReverseResearch"}}, "results": results}}}
	b, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
func renderSTIX(d Document) ([]byte, error) {
	objects := []any{}
	for _, ioc := range d.IOCs {
		pattern := fmt.Sprintf("[%s:value = '%s']", strings.ReplaceAll(ioc.Type, "-", "_"), strings.ReplaceAll(ioc.Value, "'", "\\'"))
		objects = append(objects, map[string]any{"type": "indicator", "spec_version": "2.1", "id": stableSTIXID("indicator", d.CaseID+ioc.ID), "created": d.GeneratedUTC, "modified": d.GeneratedUTC, "pattern_type": "stix", "pattern": pattern, "valid_from": d.GeneratedUTC})
	}
	for _, f := range d.Findings {
		objects = append(objects, map[string]any{"type": "vulnerability", "spec_version": "2.1", "id": stableSTIXID("vulnerability", d.CaseID+f.ID), "created": d.GeneratedUTC, "modified": d.GeneratedUTC, "name": f.Title, "description": f.Conclusion})
	}
	for _, t := range d.TTPs {
		objects = append(objects, map[string]any{"type": "attack-pattern", "spec_version": "2.1", "id": stableSTIXID("attack-pattern", d.CaseID+t.ID), "created": d.GeneratedUTC, "modified": d.GeneratedUTC, "name": t.Technique, "external_references": []any{map[string]any{"source_name": "mitre-attack", "external_id": t.Technique}}})
	}
	root := map[string]any{"type": "bundle", "id": stableSTIXID("bundle", d.CaseID+d.CaseSHA256), "objects": objects}
	b, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
func stableSTIXID(kind, seed string) string {
	sum := sha256.Sum256([]byte(seed))
	h := hex.EncodeToString(sum[:16])
	return kind + "--" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
func SupportedFormats() []string {
	v := []string{"html", "json", "markdown", "sarif", "stix"}
	sort.Strings(v)
	return v
}
