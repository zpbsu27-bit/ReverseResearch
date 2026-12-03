package appinspect

import "sort"

type applicationRelationPreviewCandidate struct {
	moduleIndex int
	priority    int
	path        string
	astNode     int
	ordinal     int
	relation    ModuleRelation
}

func applicationRelationPreviewPriority(kind string) int {
	switch kind {
	case "import", "re-export", "module-request":
		return 0
	case "import-binding":
		return 1
	case "export-binding", "commonjs-export-candidate", "commonjs-export-member-candidate",
		"shadowed-export-assignment", "bundle-export-candidate", "bundle-export-object-candidate":
		return 2
	case "bundle-module-request", "bundle-entry-candidate":
		return 3
	case "bundle-async-chunk-candidate":
		return 4
	case "bundle-chunk":
		return 5
	case "bundle-registration-candidate":
		return 6
	default:
		return 7
	}
}

func applyApplicationRelationPreview(report *ApplicationReport, modules []ApplicationModule, start int) {
	candidates := make([]applicationRelationPreviewCandidate, 0, MaxApplicationRelationPreviewTotal*2)
	for i := range report.Modules {
		full := modules[start+i].Relations
		report.Modules[i].RelationCount = len(full)
		report.Modules[i].Relations = []ModuleRelation{}
		report.Modules[i].RelationPreviewComplete = len(full) == 0
		for ordinal, relation := range full {
			candidates = append(candidates, applicationRelationPreviewCandidate{
				moduleIndex: i, priority: applicationRelationPreviewPriority(relation.Kind),
				path: modules[start+i].Path, astNode: relation.ASTNode,
				ordinal: ordinal, relation: relation,
			})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		left, right := candidates[i], candidates[j]
		if left.priority != right.priority {
			return left.priority < right.priority
		}
		if left.path != right.path {
			return left.path < right.path
		}
		if left.astNode != right.astNode {
			return left.astNode < right.astNode
		}
		return left.ordinal < right.ordinal
	})
	for _, candidate := range candidates[:min(len(candidates), MaxApplicationRelationPreviewTotal)] {
		report.Modules[candidate.moduleIndex].Relations = append(
			report.Modules[candidate.moduleIndex].Relations, candidate.relation,
		)
	}
	for i := range report.Modules {
		report.Modules[i].RelationPreviewComplete =
			len(report.Modules[i].Relations) == report.Modules[i].RelationCount
	}
}
