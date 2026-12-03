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

type asarEvidenceExcerpt struct {
	Archive              appinspect.ASARInventoryReport       `json:"archive"`
	Application          *appinspect.ApplicationSummaryReport `json:"application,omitempty"`
	ModuleAnalysisStatus string                               `json:"module_analysis_status"`
	ModuleAnalysisError  string                               `json:"module_analysis_error,omitempty"`
}

func executeASARInventory(ctx context.Context, service *Service, identity targetidentity.Identity) (evidenceStepOutput, error) {
	if err := ctx.Err(); err != nil {
		return evidenceStepOutput{}, err
	}
	if !strings.EqualFold(filepath.Ext(identity.Path), ".asar") {
		return evidenceStepOutput{}, errors.New("asar-inventory requires an Electron .asar archive; no archive extraction or format guessing is performed")
	}

	moduleSummary, moduleErr := service.InspectApplicationSummary(identity.Path, appinspect.ApplicationSummaryOptions{
		ExpectedSHA256: identity.SHA256, ModuleSampleLimit: 8,
		FactSampleLimit: 4, RelationSampleLimit: 3,
	})
	var archive appinspect.ASARInventoryReport
	var err error
	if moduleErr == nil {
		if moduleSummary.SHA256 != identity.SHA256 || !moduleSummary.InventoryComplete ||
			!isEvidenceSHA256(moduleSummary.ModuleGraphSHA256) || moduleSummary.ASARInventory == nil {
			return evidenceStepOutput{}, errors.New("application summary did not preserve the pinned ASAR SHA-256, complete entry inventory, and module summary digest")
		}
		archive = *moduleSummary.ASARInventory
	} else {
		// Preserve a valid archive inventory when a selected JavaScript entry is
		// malformed or exceeds the existing appinspect source-analysis budget.
		archive, err = service.InspectASARInventory(identity.Path, appinspect.ASARInventoryOptions{
			ExpectedSHA256: identity.SHA256, SampleLimit: 64,
		})
		if err != nil {
			return evidenceStepOutput{}, fmt.Errorf("inspect ASAR inventory after application summary failure: %w (application summary: %v)", err, moduleErr)
		}
	}
	if archive.SHA256 != identity.SHA256 || !archive.InventoryComplete ||
		!isEvidenceSHA256(archive.InventorySHA256) {
		return evidenceStepOutput{}, errors.New("ASAR inventory did not preserve the pinned target SHA-256 and complete inventory digest")
	}
	if err := ctx.Err(); err != nil {
		return evidenceStepOutput{}, err
	}

	excerpt := asarEvidenceExcerpt{
		Archive: archive, ModuleAnalysisStatus: "unavailable",
	}
	limitations := append([]string(nil), archive.Limitations...)
	records := archive.TotalEntries
	if moduleErr != nil {
		excerpt.ModuleAnalysisError = truncateEvidenceText(moduleErr.Error(), 512)
		limitations = append(limitations, "bounded Webpack/module clue analysis was unavailable: "+excerpt.ModuleAnalysisError)
	} else {
		excerpt.Application = &moduleSummary
		excerpt.ModuleAnalysisStatus = "complete"
		records += moduleSummary.TotalModules + moduleSummary.TotalVirtualModules
		limitations = append(limitations, moduleSummary.Limitations...)
	}
	if err := ctx.Err(); err != nil {
		return evidenceStepOutput{}, err
	}
	body, err := json.MarshalIndent(excerpt, "", "  ")
	if err != nil {
		return evidenceStepOutput{}, fmt.Errorf("encode ASAR Evidence excerpt: %w", err)
	}
	if len(body) == 0 || len(body) > evidenceStepOutputLimit {
		return evidenceStepOutput{}, fmt.Errorf("ASAR Evidence excerpt exceeds %d bytes", evidenceStepOutputLimit)
	}
	notes := fmt.Sprintf("step=asar-inventory; entries=%d; files=%d; javascript=%d; package_manifests=%d; webpack_path_candidates=%d; inventory_sha256=%s",
		archive.TotalEntries, archive.FileEntries, archive.JavaScriptEntries,
		archive.PackageManifestEntries, archive.WebpackPathCandidatesCount, archive.InventorySHA256)
	if moduleErr == nil {
		notes += fmt.Sprintf("; modules=%d; virtual_modules=%d; bundle_facts=%d; module_graph_sha256=%s",
			moduleSummary.TotalModules, moduleSummary.TotalVirtualModules,
			moduleSummary.TotalBundleFacts, moduleSummary.ModuleGraphSHA256)
	}
	return evidenceStepOutput{
		Raw: body, Command: "appinspect.InspectApplicationSummary (ASAR inventory + bounded module analysis)",
		Tool: "builtin", ExitCode: 0, Pages: 1, Records: records,
		Summary:      "Electron ASAR entry inventory and bounded Webpack module clues captured for target SHA-256 " + identity.SHA256,
		EvidenceKind: "bundle-inventory", Notes: notes,
		ReproCommand: "appinspect.InspectASARInventory + appinspect.InspectApplicationSummary",
		Limitations:  limitations,
	}, nil
}
