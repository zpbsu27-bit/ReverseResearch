package appinspect

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reverseresearch/internal/appinspect/testfixture"
	"reverseresearch/internal/targetidentity"
	"strconv"
	"strings"
	"testing"
)

func input(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
func TestASARReadsPackedBytesAndRejectsHiddenCorruption(t *testing.T) {
	p := input(t, "app.asar", testfixture.JavaScriptASAR())
	r, err := InspectASAR(p, PageOptions{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if r.TotalEntries != 4 || len(r.Entries) != 1 || r.CoverageComplete || r.NextOffset == nil {
		t.Fatalf("inventory %+v", r)
	}
	b, err := ReadASAR(p, EntryReadOptions{Entry: "main.js", Limit: 7, ExpectedSHA256: r.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	text, _ := base64.StdEncoding.DecodeString(b.DataBase64)
	if string(text) != "import " || b.CoverageComplete || b.ContentSHA256 == "" {
		t.Fatalf("read %+v", b)
	}
	for _, name := range []string{"external.js", "link.js"} {
		b, err := ReadASAR(p, EntryReadOptions{Entry: name})
		if err != nil || b.Entry.Available || b.Entry.UnavailableReason == "" {
			t.Fatalf("unavailable %+v %v", b, err)
		}
	}
	if _, err := InspectASAR(p, PageOptions{ExpectedSHA256: strings.Repeat("0", 64)}); err == nil {
		t.Fatal("accepted stale archive")
	}
	for _, header := range []string{
		`{"files":{"../escape":{"size":1,"offset":"0"}}}`,
		`{"files":{"a":{"size":1,"offset":"0"},"a":{"size":1,"offset":"1"}}}`,
		`{"files":{"a":{"size":2,"offset":"0"},"z":{"size":2,"offset":"1"}}}`,
		`{"files":{"a":{"size":1,"offset":"0"},"z":{"size":100,"offset":"2"}}}`,
	} {
		p := input(t, "bad.asar", testfixture.ASAR(header, []byte("abc")))
		if _, err := InspectASAR(p, PageOptions{Limit: 1}); err == nil {
			t.Fatalf("accepted invalid hidden entry: %s", header)
		}
	}
}

func TestASARIntegrityIsCheckedBeforePaging(t *testing.T) {
	header := `{"files":{"a":{"size":3,"offset":"0","integrity":{"algorithm":"SHA256","hash":"` + digest([]byte("abc")) + `","blockSize":2,"blocks":["` + digest([]byte("ab")) + `","` + digest([]byte("c")) + `"]}}}}`
	p := input(t, "integrity.asar", testfixture.ASAR(header, []byte("abc")))
	r, err := InspectASAR(p, PageOptions{})
	if err != nil || r.Entries[0].IntegrityState != "declared-sha256-verified" {
		t.Fatalf("integrity %+v %v", r, err)
	}
	p = input(t, "mismatch.asar", testfixture.ASAR(header, []byte("abd")))
	if _, err := InspectASAR(p, PageOptions{}); err == nil {
		t.Fatal("accepted integrity mismatch")
	}
}
func TestJavaScriptASTAndApplicationPreserveCandidates(t *testing.T) {
	code := []byte(`import x from './bridge.js'; const unrelated="require('fake')"; function require(x){return x}; require('shadow'); ipcRenderer.invoke(channel); fetch('/api');`)
	p := input(t, "module.js", code)
	r, err := InspectJavaScript(p, JavaScriptOptions{})
	if err != nil {
		t.Fatal(err)
	}
	imports, shadow, dynamic := 0, 0, false
	for _, f := range r.Facts {
		if f.Kind == "import" {
			imports++
		}
		if f.Kind == "shadowed-module-call" {
			shadow++
		}
		if f.Kind == "electron-api-candidate" && f.Dynamic {
			dynamic = true
		}
		if f.Kind == "module-request" {
			t.Fatalf("shadow/string invented module: %+v", f)
		}
	}
	if imports != 1 || shadow != 1 || !dynamic {
		t.Fatalf("facts %+v", r)
	}
	if _, err := InspectJavaScript(input(t, "bad.js", []byte("function {")), JavaScriptOptions{}); err == nil {
		t.Fatal("accepted malformed JS")
	}
	a := input(t, "app.asar", testfixture.JavaScriptASAR())
	graph, err := InspectApplication(a, PageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Modules) != 4 || graph.ExecutionPerformed {
		t.Fatalf("graph %+v", graph)
	}
	found := false
	for _, m := range graph.Modules {
		if m.Path == "main.js" {
			for _, rel := range m.Relations {
				if rel.Specifier == "./bridge.js" && rel.Resolution == "admitted-path-candidate" && len(rel.Candidates) == 1 && rel.Candidates[0] == "bridge.js" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("missing declared module relationship: %+v", graph)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.js"), []byte("import './b.js'"), 0o600)
	os.WriteFile(filepath.Join(dir, "b.js"), []byte("export const b=1"), 0o600)
	first, err := InspectApplication(dir, PageOptions{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "b.js"), []byte("export const b=2"), 0o600)
	if _, err := InspectApplication(dir, PageOptions{Offset: 1, ExpectedSHA256: first.SHA256}); err == nil {
		t.Fatal("directory digest fence failed")
	}
}
func TestManagedMetadataCILAndComparisonUseBuildLocalTokens(t *testing.T) {
	p := input(t, "demo.dll", testfixture.Managed(42))
	r, err := InspectManaged(p, PageOptions{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !r.MetadataAvailable || r.Assembly != "Demo" || r.MVID != "12345678-9abc-def0-0102-030405060708" || r.TotalMethods != 2 || r.Methods[0].DeclaringType != "Example.Program" || len(r.NativeImports) != 1 || r.NativeImports[0].EntryPoint != "GetTickCount" {
		t.Fatalf("metadata %+v", r)
	}
	il, err := InspectManagedMethod(p, ManagedMethodOptions{Token: "0x06000001"})
	if err != nil {
		t.Fatal(err)
	}
	if il.TotalInstructions != 3 || il.Instructions[1].Opcode != "call" || il.Instructions[1].Token != "0x06000002" || il.Instructions[1].TargetName != "Native" || il.Instructions[1].Relationship != "declared-call" || il.ExecutionPerformed {
		t.Fatalf("CIL %+v", il)
	}
	unavailable, err := InspectManagedMethod(p, ManagedMethodOptions{Token: "0x06000002"})
	if err != nil || unavailable.BodyAvailable {
		t.Fatalf("native body %+v %v", unavailable, err)
	}
	other := input(t, "other.dll", testfixture.Managed(43))
	c, err := CompareManaged(p, other, CompareOptions{})
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	for _, i := range c.Items {
		if i.ILComparable && !i.SameILBytes {
			changed = true
		}
	}
	if !changed {
		t.Fatalf("missed changed CIL: %+v", c)
	}
	if _, err := CompareManaged(p, other, CompareOptions{PageOptions: PageOptions{ExpectedSHA256: strings.Repeat("0", 64)}}); err == nil {
		t.Fatal("comparison digest fence failed")
	}
	for _, il := range [][]byte{{0x2b, 0xff, 0x2a}, {0xfe}, {0x28, 1}, {0x45, 0xff, 0xff, 0xff, 0xff}, {0xf7}} {
		if _, err := (&metadata{}).decodeCIL(il); err == nil {
			t.Fatalf("accepted invalid CIL %x", il)
		}
	}
	bad := testfixture.Managed(42)
	for i := 0x300; i < 0x304; i++ {
		bad[i] = 0
	}
	if _, err := InspectManaged(input(t, "bad.dll", bad), PageOptions{}); err == nil {
		t.Fatal("accepted malformed metadata")
	}
}
func TestPortableContainersGoMetadataEVMAndZIP(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	goInfo, err := InspectGoBinary(exe, PageOptions{})
	if err != nil || !goInfo.BuildInfoAvailable || goInfo.ExecutionPerformed {
		t.Fatalf("Go executable %+v %v", goInfo, err)
	}
	layout, err := targetidentity.InspectBounded(input(t, "layout.dll", testfixture.Managed(1)), MaxArtifactBytes)
	if err != nil || layout.Format != "pe" || layout.PE.Machine != "i386" || len(layout.PE.Sections) != 1 {
		t.Fatalf("layout %+v %v", layout, err)
	}
	p := input(t, "evm.hex", []byte("0x63a9059cbb1460105700"))
	evm, err := InspectEVM(context.Background(), p, EVMOptions{PageOptions: PageOptions{Limit: 2}})
	if err != nil || evm.TotalInstructions != 5 || evm.Instructions[0].Offset != 0 || len(evm.Selectors) != 1 || evm.Selectors[0].Value != "0xa9059cbb" || evm.CoverageComplete {
		t.Fatalf("EVM %+v %v", evm, err)
	}
	if _, err := InspectEVM(context.Background(), input(t, "truncated", []byte("63ab")), EVMOptions{}); err == nil {
		t.Fatal("accepted truncated PUSH")
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("app/main.js")
	w.Write([]byte("hello"))
	z.Close()
	p = input(t, "app.zip", b.Bytes())
	zr, err := InspectZIP(p, PageOptions{})
	if err != nil || zr.TotalEntries != 1 {
		t.Fatalf("zip %+v %v", zr, err)
	}
	read, err := ReadZIP(p, EntryReadOptions{Entry: "app/main.js", Limit: 2, ExpectedSHA256: zr.SHA256})
	if err != nil || !read.CRCVerified || read.CoverageComplete || read.NextOffset == nil {
		t.Fatalf("read %+v %v", read, err)
	}
	b.Reset()
	z = zip.NewWriter(&b)
	z.Create("../escape")
	z.Close()
	if _, err := InspectZIP(input(t, "bad.zip", b.Bytes()), PageOptions{}); err == nil {
		t.Fatal("accepted ZIP traversal")
	}
}

func TestASARInventoryAndWebpackApplicationSummary(t *testing.T) {
	path := input(t, "app.asar", testfixture.JavaScriptBundlerASAR())
	archive, err := InspectASARInventory(path, ASARInventoryOptions{SampleLimit: 8})
	if err != nil {
		t.Fatal(err)
	}
	if !archive.InventoryComplete || archive.TotalEntries != 1 ||
		archive.JavaScriptEntries != 1 || archive.WebpackPathCandidatesCount == 0 ||
		len(archive.WebpackPathCandidates) == 0 ||
		!strings.Contains(archive.WebpackPathCandidates[0], "bundle.js") ||
		len(archive.InventorySHA256) != 64 || len(archive.SHA256) != 64 ||
		archive.ExecutionPerformed || archive.NetworkInteraction {
		t.Fatalf("ASAR inventory summary=%+v", archive)
	}
	if len(archive.EntrySample) != 1 || archive.EntrySample[0].Path != "bundle.js" ||
		archive.EntrySample[0].Kind != "file" || !archive.EntrySample[0].Available {
		t.Fatalf("ASAR entry sample=%+v", archive.EntrySample)
	}

	application, err := InspectApplicationSummary(path, ApplicationSummaryOptions{
		ExpectedSHA256: archive.SHA256, ModuleSampleLimit: 8,
		FactSampleLimit: 4, RelationSampleLimit: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !application.InventoryComplete || application.ASARInventory == nil || !application.ASARInventory.InventoryComplete || application.ASARInventory.TotalEntries != archive.TotalEntries || application.TotalModules != 1 ||
		application.SelectedInputs != 1 || application.TotalVirtualModules == 0 ||
		application.TotalBundleFacts == 0 || application.TotalFacts == 0 ||
		application.BundlerProfile != "webpack-rspack-esbuild-static-v1" ||
		len(application.ModuleGraphSHA256) != 64 ||
		!application.ModuleSampleLimited || len(application.ModuleSample) != 1 ||
		application.ExecutionPerformed || application.NetworkInteraction {
		t.Fatalf("application summary=%+v", application)
	}
	foundModule, foundRequest := false, false
	for _, fact := range application.ModuleSample[0].BundleFacts {
		if fact.Kind == "bundle-module-candidate" && fact.Framework == "webpack" {
			foundModule = true
		}
		if fact.Kind == "bundle-module-request" {
			foundRequest = true
		}
	}
	if !foundModule || !foundRequest {
		t.Fatalf("Webpack module/request clues were not retained: %+v", application.ModuleSample[0].BundleFacts)
	}
	if _, err := InspectApplicationSummary(path, ApplicationSummaryOptions{
		ExpectedSHA256: strings.Repeat("0", 64),
	}); err == nil {
		t.Fatal("application summary accepted a stale ASAR identity")
	}
}

func TestASARInventorySummaryKeepsCompleteDigestWithBoundedSample(t *testing.T) {
	path := input(t, "app.asar", testfixture.JavaScriptASAR())
	archive, err := InspectASARInventory(path, ASARInventoryOptions{SampleLimit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !archive.InventoryComplete || archive.TotalEntries != 4 ||
		len(archive.EntrySample) != 2 || !archive.SampleLimited ||
		len(archive.InventorySHA256) != 64 {
		t.Fatalf("bounded ASAR inventory=%+v", archive)
	}
	if _, err := InspectASARInventory(path, ASARInventoryOptions{
		ExpectedSHA256: strings.Repeat("0", 64),
	}); err == nil {
		t.Fatal("ASAR inventory accepted a stale SHA-256")
	}
}

func TestInspectApplicationGraphPagesWebpackFactoriesEntriesAndChunks(t *testing.T) {
	path := input(t, "app.asar", testfixture.JavaScriptBundlerASAR())
	archive, err := InspectASARInventory(path, ASARInventoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := InspectApplicationGraph(path, PageOptions{
		ExpectedSHA256: archive.SHA256, Limit: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !first.InventoryComplete || first.CoverageComplete || first.NextOffset == nil ||
		*first.NextOffset != 4 || first.TotalModules != 1 ||
		first.TotalVirtualModules < 2 || first.TotalRelations == 0 ||
		first.TotalRecords <= len(first.Records) || len(first.GraphSHA256) != 64 ||
		first.ASARInventory == nil || first.ASARInventory.InventorySHA256 != archive.InventorySHA256 ||
		first.ExecutionPerformed || first.NetworkInteraction {
		t.Fatalf("first graph page=%+v", first)
	}

	seen := map[string]bool{}
	kinds := map[string]bool{}
	recordTypes := map[string]bool{}
	offset := 0
	graphSHA := first.GraphSHA256
	for {
		page, err := InspectApplicationGraph(path, PageOptions{
			ExpectedSHA256: archive.SHA256, Offset: offset, Limit: 4,
		})
		if err != nil {
			t.Fatalf("graph page offset %d: %v", offset, err)
		}
		if page.GraphSHA256 != graphSHA || page.TotalRecords != first.TotalRecords ||
			!page.InventoryComplete || page.Offset != offset {
			t.Fatalf("graph page identity changed at offset %d: %+v", offset, page)
		}
		for _, record := range page.Records {
			if record.ID == "" || seen[record.ID] {
				t.Fatalf("missing or duplicate graph record ID at offset %d: %+v", offset, record)
			}
			seen[record.ID] = true
			recordTypes[record.Type] = true
			if record.Type == "relation" || record.Type == "virtual-module" {
				kinds[record.Kind] = true
			}
		}
		if page.NextOffset == nil {
			break
		}
		offset = *page.NextOffset
	}
	for _, kind := range []string{
		"bundle-module-candidate", "bundle-module-request", "bundle-entry-candidate",
		"bundle-async-chunk-candidate", "bundle-chunk", "bundle-registration-candidate",
		"bundle-export-candidate",
	} {
		if !kinds[kind] {
			t.Fatalf("module graph omitted %s: kinds=%v", kind, kinds)
		}
	}
	if !recordTypes["module"] || !recordTypes["virtual-module"] || !recordTypes["relation"] {
		t.Fatalf("module graph omitted a node/edge class: %v", recordTypes)
	}
	if len(seen) != first.TotalRecords {
		t.Fatalf("graph record coverage=%d, declared total=%d", len(seen), first.TotalRecords)
	}
	if _, err := InspectApplicationGraph(path, PageOptions{
		ExpectedSHA256: strings.Repeat("0", 64), Limit: 4,
	}); err == nil {
		t.Fatal("application graph accepted a stale source SHA-256")
	}
	if _, err := InspectApplicationGraph(path, PageOptions{Limit: 17}); err == nil {
		t.Fatal("application graph accepted a page larger than the bounded limit")
	}
}

func TestInspectApplicationGraphLinksFileImportsAndExports(t *testing.T) {
	root := t.TempDir()
	mainSource := []byte(`import { value } from "./dep.js"; export const result = value;`)
	depSource := []byte(`export const value = 7;`)
	if err := os.WriteFile(filepath.Join(root, "main.js"), mainSource, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "dep.js"), depSource, 0o600); err != nil {
		t.Fatal(err)
	}
	graph, err := InspectApplicationGraph(root, PageOptions{Limit: 16})
	if err != nil {
		t.Fatal(err)
	}
	if !graph.InventoryComplete || !graph.CoverageComplete ||
		graph.TotalModules != 2 || graph.TotalImports == 0 ||
		graph.TotalExports == 0 || len(graph.GraphSHA256) != 64 {
		t.Fatalf("file module graph summary=%+v", graph)
	}
	foundImport, foundExport := false, false
	for _, record := range graph.Records {
		if record.Type != "relation" {
			continue
		}
		if record.Kind == "import" && record.SourcePath == "main.js" {
			foundImport = len(record.CandidatePaths) == 1 && record.CandidatePaths[0] == "dep.js" &&
				len(record.CandidateNodeIDs) == 1 && record.Resolution == "admitted-path-candidate" &&
				record.SourceSHA256 != ""
		}
		if record.Kind == "export-binding" && record.SourcePath == "main.js" {
			foundExport = record.ExportName == "result" && record.FromNodeID != ""
		}
	}
	if !foundImport || !foundExport {
		t.Fatalf("file import/export relations missing: %+v", graph.Records)
	}
}

func TestInspectApplicationGraphBoundsLargeASARPagesAndSummary(t *testing.T) {
	const moduleCount = 64
	files := make(map[string]any, moduleCount)
	var payload bytes.Buffer
	for i := 0; i < moduleCount; i++ {
		name := fmt.Sprintf("module-%03d.js", i)
		source := []byte(fmt.Sprintf(
			"import %q; export const value = %d;",
			fmt.Sprintf("./module-%03d.js", (i+1)%moduleCount), i,
		))
		files[name] = map[string]any{
			"size": len(source), "offset": strconv.Itoa(payload.Len()),
		}
		_, _ = payload.Write(source)
	}
	header, err := json.Marshal(map[string]any{"files": files})
	if err != nil {
		t.Fatal(err)
	}
	path := input(t, "large.asar", testfixture.ASAR(string(header), payload.Bytes()))
	archive, err := InspectASARInventory(path, ASARInventoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := InspectApplicationGraph(path, PageOptions{
		ExpectedSHA256: archive.SHA256, Limit: MaxApplicationGraphPage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !first.InventoryComplete || first.CoverageComplete ||
		first.TotalModules != moduleCount || first.TotalRecords < moduleCount*3 ||
		len(first.Records) != MaxApplicationGraphPage || first.NextOffset == nil ||
		*first.NextOffset != MaxApplicationGraphPage || len(first.GraphSHA256) != 64 {
		t.Fatalf("large ASAR graph page was not bounded and complete: %+v", first)
	}
	firstBody, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(firstBody) > 48<<10 {
		t.Fatalf("large ASAR graph page exceeded 48 KiB: %d", len(firstBody))
	}

	summary, err := InspectApplicationGraphSummary(path, ApplicationGraphSummaryOptions{
		ExpectedSHA256: archive.SHA256, SampleLimit: MaxApplicationGraphPage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.InventoryComplete || !summary.SampleLimited ||
		summary.TotalRecords != first.TotalRecords ||
		summary.GraphSHA256 != first.GraphSHA256 ||
		len(summary.RecordSample) != MaxApplicationGraphPage {
		t.Fatalf("large ASAR graph summary lost complete inventory identity: %+v", summary)
	}
	summaryBody, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	if len(summaryBody) > 48<<10 {
		t.Fatalf("large ASAR graph summary exceeded 48 KiB: %d", len(summaryBody))
	}

	seen := make(map[string]bool, first.TotalRecords)
	for offset := 0; ; {
		page, err := InspectApplicationGraph(path, PageOptions{
			ExpectedSHA256: archive.SHA256, Offset: offset, Limit: MaxApplicationGraphPage,
		})
		if err != nil {
			t.Fatalf("large ASAR graph page offset %d: %v", offset, err)
		}
		if page.GraphSHA256 != first.GraphSHA256 || page.TotalRecords != first.TotalRecords {
			t.Fatalf("large ASAR graph identity changed at offset %d", offset)
		}
		for _, record := range page.Records {
			if record.ID == "" || seen[record.ID] {
				t.Fatalf("large ASAR graph duplicate/missing record ID at offset %d: %+v", offset, record)
			}
			seen[record.ID] = true
		}
		if page.NextOffset == nil {
			break
		}
		offset = *page.NextOffset
	}
	if len(seen) != first.TotalRecords {
		t.Fatalf("large ASAR graph coverage=%d, declared=%d", len(seen), first.TotalRecords)
	}
}

func TestApplicationGraphRecordBudgetRejectsOverflow(t *testing.T) {
	modules := make([]ApplicationModule, MaxApplicationGraphRecords+1)
	for i := range modules {
		modules[i] = ApplicationModule{
			Path:      fmt.Sprintf("module-%06d.js", i),
			SHA256:    strings.Repeat("0", 64),
			Available: true,
		}
	}
	analysis := applicationAnalysis{
		abs:      "synthetic-application",
		hash:     strings.Repeat("1", 64),
		identity: "directory-inventory-sha256",
		modules:  modules,
	}
	if _, _, err := applicationGraphRecords(analysis); err == nil ||
		!strings.Contains(err.Error(), "application graph records exceed") {
		t.Fatalf("application graph accepted more than %d records: %v", MaxApplicationGraphRecords, err)
	}
}

func TestInspectApplicationGraphMapsWebpackChunkFilenameCandidate(t *testing.T) {
	files := map[string]string{
		"main.js":    "self.webpackChunkDemo.push([[0],{0:function(module,exports,require){require.e(\"lazy\");}}]);",
		"runtime.js": "self.webpackChunkDemo.push([[1],{1:function(){}},function(require){require.u=function(id){return \"js/\"+id+\".js\";};}]);",
		"chunk.js":   "self.webpackChunkDemo.push([[\"lazy\"],{2:function(){}}]);",
	}
	root := applicationTree(t, files)
	graph, err := InspectApplicationGraph(root, PageOptions{Limit: MaxApplicationGraphPage})
	if err != nil {
		t.Fatal(err)
	}
	if graph.TotalChunkFilenameTemplates != 1 || graph.TotalChunkFilenameMappings != 1 ||
		graph.AmbiguousChunkFilenameMappings != 0 {
		t.Fatalf("unique chunk filename template was not linked: %+v", graph)
	}
	summary, err := InspectApplicationGraphSummary(root, ApplicationGraphSummaryOptions{
		SampleLimit: MaxApplicationGraphPage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.TotalChunkFilenameTemplates != 1 || summary.TotalChunkFilenameMappings != 1 ||
		summary.AmbiguousChunkFilenameMappings != 0 {
		t.Fatalf("graph summary lost unique chunk filename mapping counts: %+v", summary)
	}
	var mapping *ApplicationGraphRecord
	for i := range graph.Records {
		record := &graph.Records[i]
		if record.Kind == "bundle-chunk-filename-map-candidate" {
			mapping = record
			break
		}
	}
	if mapping == nil || mapping.SourcePath != "main.js" ||
		mapping.Specifier != "lazy" || mapping.TargetPath != "js/lazy.js" ||
		mapping.Resolution != "static-template-expanded-candidate" ||
		mapping.Authority != "static-cross-module-inference" ||
		mapping.EpistemicState != "inferred" || mapping.ToNodeID != "" {
		t.Fatalf("chunk filename mapping was missing or overstated file existence: %+v", mapping)
	}
}

func TestInspectApplicationGraphMarksAmbiguousChunkFilenameTemplates(t *testing.T) {
	files := map[string]string{
		"main.js":     "self.webpackChunkDemo.push([[0],{0:function(module,exports,require){require.e(\"lazy\");}}]);",
		"runtime1.js": "self.webpackChunkDemo.push([[1],{1:function(){}},function(require){require.u=function(id){return \"js/\"+id+\".js\";};}]);",
		"runtime2.js": "self.webpackChunkDemo.push([[2],{2:function(){}},function(require){require.u=function(id){return \"assets/\"+id+\".js\";};}]);",
	}
	root := applicationTree(t, files)
	graph, err := InspectApplicationGraph(root, PageOptions{Limit: MaxApplicationGraphPage})
	if err != nil {
		t.Fatal(err)
	}
	if graph.TotalChunkFilenameTemplates != 2 || graph.TotalChunkFilenameMappings != 0 ||
		graph.AmbiguousChunkFilenameMappings != 1 || graph.AmbiguousBundleRequests != 0 {
		t.Fatalf("multiple runtime filename templates were not kept ambiguous: %+v", graph)
	}
	for _, record := range graph.Records {
		if record.Kind == "bundle-chunk-filename-map-candidate" {
			if record.Resolution != "bundle-target-ambiguous" || record.TargetPath != "" ||
				len(record.CandidatePaths) != 2 || record.SourcePath != "main.js" {
				t.Fatalf("ambiguous chunk filename candidates were overclaimed: %+v", record)
			}
			return
		}
	}
	t.Fatal("ambiguous chunk filename relation missing")
}

func TestInspectApplicationGraphDoesNotMapDynamicChunkID(t *testing.T) {
	files := map[string]string{
		"main.js":    "self.webpackChunkDemo.push([[0],{0:function(module,exports,require){require.e(chunkId);}}]);",
		"runtime.js": "self.webpackChunkDemo.push([[1],{1:function(){}},function(require){require.u=function(id){return \"js/\"+id+\".js\";};}]);",
	}
	root := applicationTree(t, files)
	graph, err := InspectApplicationGraph(root, PageOptions{Limit: MaxApplicationGraphPage})
	if err != nil {
		t.Fatal(err)
	}
	if graph.TotalChunkFilenameTemplates != 1 || graph.TotalChunkFilenameMappings != 0 ||
		graph.AmbiguousChunkFilenameMappings != 0 {
		t.Fatalf("dynamic chunk ID was incorrectly mapped: %+v", graph)
	}
	for _, record := range graph.Records {
		if record.Kind == "bundle-chunk-filename-map-candidate" {
			t.Fatalf("dynamic chunk ID produced a filename candidate: %+v", record)
		}
	}
	summary, err := InspectApplicationGraphSummary(root, ApplicationGraphSummaryOptions{
		SampleLimit: MaxApplicationGraphPage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.TotalChunkFilenameTemplates != 1 || summary.TotalChunkFilenameMappings != 0 ||
		summary.AmbiguousChunkFilenameMappings != 0 {
		t.Fatalf("graph summary lost chunk filename counters: %+v", summary)
	}
}
