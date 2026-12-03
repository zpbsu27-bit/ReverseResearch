package appinspect

import (
	"sort"
	"strings"
)

func applicationChunkFilenameRuntimeKey(bundle *JavaScriptBundle) string {
	if bundle == nil || bundle.Framework == "" || bundle.Runtime == "" {
		return ""
	}
	return bundle.Framework + "\x00" + bundle.Runtime
}

func applyApplicationChunkFilenameMappings(modules []ApplicationModule) {
	templates := make(map[string]map[string]struct{})
	for _, module := range modules {
		for _, relation := range module.Relations {
			if relation.Kind != "bundle-chunk-filename-template-candidate" ||
				relation.Bundle == nil || strings.Count(relation.Specifier, "{id}") != 1 {
				continue
			}
			key := applicationChunkFilenameRuntimeKey(relation.Bundle)
			if key == "" {
				continue
			}
			if templates[key] == nil {
				templates[key] = make(map[string]struct{})
			}
			templates[key][relation.Specifier] = struct{}{}
		}
	}

	for i := range modules {
		additions := make([]ModuleRelation, 0)
		for _, request := range modules[i].Relations {
			if request.Kind != "bundle-async-chunk-candidate" ||
				request.Bundle == nil || request.Dynamic || request.Specifier == "" {
				continue
			}
			key := applicationChunkFilenameRuntimeKey(request.Bundle)
			values := make([]string, 0, len(templates[key]))
			for template := range templates[key] {
				values = append(values, template)
			}
			if len(values) == 0 {
				continue
			}
			sort.Strings(values)
			relation := ModuleRelation{
				Kind:           "bundle-chunk-filename-map-candidate",
				Specifier:      request.Specifier,
				Loader:         "bundler-static",
				ASTNode:        request.ASTNode,
				ValueKind:      "webpack-chunk-filename-template-expansion",
				Authority:      "static-cross-module-inference",
				EpistemicState: "inferred",
				Candidates:     []string{},
				Bundle:         bundleReference(request.Bundle),
			}
			if len(values) == 1 {
				relation.Target = strings.Replace(values[0], "{id}", request.Specifier, 1)
				relation.Resolution = "static-template-expanded-candidate"
			} else {
				relation.Resolution = "bundle-target-ambiguous"
				relation.Reason = "multiple distinct static filename templates share this bundler runtime"
				for _, template := range values[:min(len(values), 3)] {
					relation.Candidates = append(
						relation.Candidates,
						strings.Replace(template, "{id}", request.Specifier, 1),
					)
				}
			}
			additions = append(additions, relation)
		}
		modules[i].Relations = append(modules[i].Relations, additions...)
		modules[i].RelationCount = len(modules[i].Relations)
	}
}
