package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"reverseresearch/internal/appinspect"
	"reverseresearch/internal/targetidentity"
)

func executeJavaScriptAST(ctx context.Context, service *Service, identity targetidentity.Identity) (evidenceStepOutput, error) {
	if err := ctx.Err(); err != nil {
		return evidenceStepOutput{}, err
	}
	if !strings.EqualFold(filepath.Ext(identity.Path), ".asar") {
		return evidenceStepOutput{}, errors.New("javascript-ast requires an Electron .asar archive for a cross-file module graph")
	}
	graph, err := service.InspectApplicationGraphSummary(identity.Path, appinspect.ApplicationGraphSummaryOptions{
		ExpectedSHA256: identity.SHA256, SampleLimit: appinspect.MaxApplicationGraphPage,
	})
	if err != nil {
		return evidenceStepOutput{}, fmt.Errorf("inspect static JavaScript module graph: %w", err)
	}
	if graph.SHA256 != identity.SHA256 || !graph.InventoryComplete ||
		!isEvidenceSHA256(graph.GraphSHA256) {
		return evidenceStepOutput{}, errors.New("application graph summary did not preserve the pinned ASAR SHA-256 and complete graph digest")
	}
	if graph.ASARInventory == nil || graph.ASARInventory.SHA256 != identity.SHA256 ||
		!graph.ASARInventory.InventoryComplete || !isEvidenceSHA256(graph.ASARInventory.InventorySHA256) {
		return evidenceStepOutput{}, errors.New("application graph summary did not preserve the complete ASAR entry inventory")
	}
	if err := ctx.Err(); err != nil {
		return evidenceStepOutput{}, err
	}
	body, err := json.MarshalIndent(graph, "", "  ")
	if err != nil {
		return evidenceStepOutput{}, fmt.Errorf("encode module-graph Evidence excerpt: %w", err)
	}
	if len(body) == 0 || len(body) > evidenceStepOutputLimit {
		return evidenceStepOutput{}, fmt.Errorf("module-graph Evidence excerpt exceeds %d bytes", evidenceStepOutputLimit)
	}
	notes := fmt.Sprintf(
		"step=javascript-ast; modules=%d; virtual_modules=%d; relations=%d; imports=%d; exports=%d; module_requests=%d; entry_candidates=%d; async_chunk_candidates=%d; chunk_registrations=%d; chunk_filename_templates=%d; chunk_filename_mappings=%d; chunk_filename_ambiguous=%d; dynamic_relations=%d; graph_records=%d; graph_sha256=%s",
		graph.TotalModules, graph.TotalVirtualModules, graph.TotalRelations,
		graph.TotalImports, graph.TotalExports, graph.TotalModuleRequests,
		graph.TotalEntryCandidates, graph.TotalChunkCandidates, graph.TotalChunkRegistrations,
		graph.TotalChunkFilenameTemplates, graph.TotalChunkFilenameMappings, graph.AmbiguousChunkFilenameMappings,
		graph.TotalDynamicRelations, graph.TotalRecords, graph.GraphSHA256,
	)
	limitations := append([]string(nil), graph.Limitations...)
	if graph.SampleLimited {
		limitations = append(limitations, fmt.Sprintf(
			"this Evidence stores a sample of %d from %d graph records; graph_sha256 and aggregate counts cover the complete graph; use app_javascript_graph offset pages for every record",
			len(graph.RecordSample), graph.TotalRecords,
		))
	}
	return evidenceStepOutput{
		Raw:     body,
		Command: "appinspect.InspectApplicationGraphSummary <target> --sample-limit 16",
		Tool:    "builtin", ExitCode: 0, Pages: 1, Records: graph.TotalRecords,
		Summary:      "Complete static JavaScript module graph inventory and source-linked Webpack relationships captured for target SHA-256 " + identity.SHA256,
		EvidenceKind: "module-graph", Notes: notes,
		ReproCommand: "appinspect.InspectApplicationGraphSummary <target> --sample-limit 16",
		Limitations:  limitations,
	}, nil
}
