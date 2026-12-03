package casebook

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

type UnknownStatus string

const (
	UnknownOpen          UnknownStatus = "open"
	UnknownInvestigating UnknownStatus = "investigating"
	UnknownBlocked       UnknownStatus = "blocked"
	UnknownContradicted  UnknownStatus = "contradicted"
	UnknownResolved      UnknownStatus = "resolved"
)

type UnknownRequest struct {
	Question        string   `json:"question"`
	Domain          string   `json:"domain"`
	Severity        string   `json:"severity,omitempty"`
	Probes          []string `json:"probes,omitempty"`
	EvidenceFor     []string `json:"evidence_for,omitempty"`
	EvidenceAgainst []string `json:"evidence_against,omitempty"`
}

type UnknownUpdateRequest struct {
	BasedOnRevision int            `json:"based_on_revision"`
	Question        *string        `json:"question,omitempty"`
	Domain          *string        `json:"domain,omitempty"`
	Severity        *string        `json:"severity,omitempty"`
	Status          *UnknownStatus `json:"status,omitempty"`
	Probes          *[]string      `json:"probes,omitempty"`
	EvidenceFor     *[]string      `json:"evidence_for,omitempty"`
	EvidenceAgainst *[]string      `json:"evidence_against,omitempty"`
	Resolution      *string        `json:"resolution,omitempty"`
}

type Unknown struct {
	ID              string        `json:"id"`
	Revision        int           `json:"revision"`
	Question        string        `json:"question"`
	Domain          string        `json:"domain"`
	Severity        string        `json:"severity"`
	Status          UnknownStatus `json:"status"`
	Probes          []string      `json:"probes,omitempty"`
	EvidenceFor     []string      `json:"evidence_for,omitempty"`
	EvidenceAgainst []string      `json:"evidence_against,omitempty"`
	Resolution      string        `json:"resolution,omitempty"`
	CreatedUTC      string        `json:"created_utc"`
	UpdatedUTC      string        `json:"updated_utc"`
}

func (s *Store) AddUnknown(caseID string, request UnknownRequest) (result Unknown, err error) {
	release, err := s.lockCase(caseID)
	if err != nil {
		return Unknown{}, err
	}
	defer func() { err = errors.Join(err, release()) }()

	value, err := s.get(caseID)
	if err != nil {
		return Unknown{}, err
	}
	item := Unknown{
		Revision: 1, Question: request.Question, Domain: request.Domain,
		Severity: request.Severity, Status: UnknownOpen,
		Probes: request.Probes, EvidenceFor: request.EvidenceFor, EvidenceAgainst: request.EvidenceAgainst,
	}
	item, err = normalizeUnknown(item)
	if err != nil {
		return Unknown{}, err
	}
	if err := validateEvidenceIDs(value, append(append([]string(nil), item.EvidenceFor...), item.EvidenceAgainst...)); err != nil {
		return Unknown{}, err
	}
	item.ID, err = newID("unk")
	if err != nil {
		return Unknown{}, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	item.CreatedUTC, item.UpdatedUTC = now, now
	value.SchemaVersion = 2
	value.Unknowns = append(value.Unknowns, item)
	value.UpdatedUTC = now
	if err := s.save(value); err != nil {
		return Unknown{}, err
	}
	return item, nil
}

func (s *Store) UpdateUnknown(caseID, unknownID string, request UnknownUpdateRequest) (result Unknown, err error) {
	if request.BasedOnRevision < 1 {
		return Unknown{}, errors.New("based_on_revision must be positive")
	}
	release, err := s.lockCase(caseID)
	if err != nil {
		return Unknown{}, err
	}
	defer func() { err = errors.Join(err, release()) }()

	value, err := s.get(caseID)
	if err != nil {
		return Unknown{}, err
	}
	index := -1
	for i := range value.Unknowns {
		if value.Unknowns[i].ID == unknownID {
			index = i
			break
		}
	}
	if index < 0 {
		return Unknown{}, fmt.Errorf("unknown research unknown id %q", unknownID)
	}
	current := value.Unknowns[index]
	if current.Revision != request.BasedOnRevision {
		return Unknown{}, fmt.Errorf("unknown revision conflict: based_on_revision=%d current_revision=%d", request.BasedOnRevision, current.Revision)
	}

	item := current
	if request.Question != nil {
		item.Question = *request.Question
	}
	if request.Domain != nil {
		item.Domain = *request.Domain
	}
	if request.Severity != nil {
		item.Severity = *request.Severity
	}
	if request.Status != nil {
		item.Status = *request.Status
		if *request.Status != current.Status &&
			*request.Status != UnknownResolved &&
			*request.Status != UnknownContradicted &&
			request.Resolution == nil {
			item.Resolution = ""
		}
	}
	if request.Probes != nil {
		item.Probes = *request.Probes
	}
	if request.EvidenceFor != nil {
		item.EvidenceFor = *request.EvidenceFor
	}
	if request.EvidenceAgainst != nil {
		item.EvidenceAgainst = *request.EvidenceAgainst
	}
	if request.Resolution != nil {
		item.Resolution = *request.Resolution
	}

	item.Revision = current.Revision + 1
	item, err = normalizeUnknown(item)
	if err != nil {
		return Unknown{}, err
	}
	if err := validateEvidenceIDs(value, append(append([]string(nil), item.EvidenceFor...), item.EvidenceAgainst...)); err != nil {
		return Unknown{}, err
	}
	if err := validateUnknownOutcome(item); err != nil {
		return Unknown{}, err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	item.UpdatedUTC = now
	value.SchemaVersion = 2
	value.Unknowns[index] = item
	value.UpdatedUTC = now
	if err := s.save(value); err != nil {
		return Unknown{}, err
	}
	return item, nil
}

func normalizeUnknown(item Unknown) (Unknown, error) {
	item.Question = strings.TrimSpace(item.Question)
	if item.Question == "" {
		return Unknown{}, errors.New("unknown question is required")
	}
	if len(item.Question) > 4096 {
		return Unknown{}, errors.New("unknown question exceeds 4096 characters")
	}
	item.Domain = strings.ToLower(strings.TrimSpace(item.Domain))
	if item.Domain == "" {
		return Unknown{}, errors.New("unknown domain is required")
	}
	if len(item.Domain) > 128 {
		return Unknown{}, errors.New("unknown domain exceeds 128 characters")
	}
	severity, err := normalizeUnknownSeverity(item.Severity)
	if err != nil {
		return Unknown{}, err
	}
	item.Severity = severity
	status, err := normalizeUnknownStatus(item.Status)
	if err != nil {
		return Unknown{}, err
	}
	item.Status = status
	item.Probes, err = normalizeUnknownList("probes", item.Probes, 32, 512)
	if err != nil {
		return Unknown{}, err
	}
	item.EvidenceFor = cleanStrings(item.EvidenceFor)
	item.EvidenceAgainst = cleanStrings(item.EvidenceAgainst)
	item.Resolution = strings.TrimSpace(item.Resolution)
	if len(item.Resolution) > 4096 {
		return Unknown{}, errors.New("unknown resolution exceeds 4096 characters")
	}
	if item.Revision < 1 {
		return Unknown{}, errors.New("unknown revision must be positive")
	}
	return item, nil
}

func normalizeUnknownList(name string, values []string, maxItems, maxLength int) ([]string, error) {
	result := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if len(value) > maxLength {
			return nil, fmt.Errorf("unknown %s entry exceeds %d characters", name, maxLength)
		}
		if seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
		if len(result) > maxItems {
			return nil, fmt.Errorf("unknown has more than %d %s entries", maxItems, name)
		}
	}
	return result, nil
}

func normalizeUnknownSeverity(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		value = "medium"
	}
	switch value {
	case "low", "medium", "high", "critical":
		return value, nil
	default:
		return "", fmt.Errorf("invalid unknown severity %q", value)
	}
}

func validUnknownSeverity(raw string) bool {
	value := strings.ToLower(strings.TrimSpace(raw))
	return value == "low" || value == "medium" || value == "high" || value == "critical"
}

func normalizeUnknownStatus(raw UnknownStatus) (UnknownStatus, error) {
	switch raw {
	case UnknownOpen, UnknownInvestigating, UnknownBlocked, UnknownContradicted, UnknownResolved:
		return raw, nil
	default:
		return "", fmt.Errorf("invalid unknown status %q", raw)
	}
}

func validateUnknownOutcome(item Unknown) error {
	switch item.Status {
	case UnknownResolved:
		if item.Resolution == "" || len(item.EvidenceFor) == 0 {
			return errors.New("resolved unknown requires resolution and evidence_for")
		}
	case UnknownContradicted:
		if item.Resolution == "" || len(item.EvidenceAgainst) == 0 {
			return errors.New("contradicted unknown requires resolution and evidence_against")
		}
	}
	return nil
}
