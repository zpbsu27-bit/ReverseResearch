package casebook

import (
	"errors"
	"fmt"
	"strings"
)

type normalizedEvidenceMetadata struct {
	Confidence  string
	Authority   string
	Coverage    string
	Limitations []string
	Location    string
}

func normalizeEvidenceChoice(name, raw, fallback string, allowed ...string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		value = fallback
	}
	for _, candidate := range allowed {
		if value == candidate {
			return value, nil
		}
	}
	return "", fmt.Errorf("invalid evidence %s %q", name, value)
}

func normalizeEvidenceMetadata(request EvidenceRequest) (normalizedEvidenceMetadata, error) {
	confidence, err := normalizeEvidenceChoice("confidence", request.Confidence, "unverified",
		"observed", "derived", "inferred", "unverified")
	if err != nil {
		return normalizedEvidenceMetadata{}, err
	}
	authority, err := normalizeEvidenceChoice("authority", request.Authority, "unspecified",
		"original-files", "controlled-run", "historical-record", "outside-service",
		"analyst-reasoning", "user-provided", "unspecified")
	if err != nil {
		return normalizedEvidenceMetadata{}, err
	}
	coverage, err := normalizeEvidenceChoice("coverage", request.Coverage, "unknown",
		"complete", "partial", "unknown")
	if err != nil {
		return normalizedEvidenceMetadata{}, err
	}
	limitations := make([]string, 0, len(request.Limitations))
	seen := make(map[string]struct{}, len(request.Limitations))
	for _, item := range request.Limitations {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if len(item) > 512 {
			return normalizedEvidenceMetadata{}, errors.New("evidence limitation exceeds 512 characters")
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		limitations = append(limitations, item)
		if len(limitations) > 32 {
			return normalizedEvidenceMetadata{}, errors.New("evidence has more than 32 limitations")
		}
	}
	location := strings.TrimSpace(request.Location)
	if len(location) > 1024 {
		return normalizedEvidenceMetadata{}, errors.New("evidence location exceeds 1024 characters")
	}
	return normalizedEvidenceMetadata{
		Confidence: confidence, Authority: authority, Coverage: coverage,
		Limitations: limitations, Location: location,
	}, nil
}
