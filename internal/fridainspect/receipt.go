package fridainspect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"reverseresearch/internal/job"
	"reverseresearch/internal/recordio"
)

const (
	scriptReceiptSchema   = "reverseresearch.frida-script-receipt.v1"
	maxScriptReceiptBytes = 64 << 10
)

type ScriptReceipt struct {
	SchemaVersion     string `json:"schema_version"`
	JobID             string `json:"job_id"`
	OperationID       string `json:"operation_id"`
	EngagementID      string `json:"engagement_id"`
	Target            string `json:"target"`
	DeviceSHA256      string `json:"device_sha256"`
	PID               uint32 `json:"pid"`
	ProcessNameSHA256 string `json:"process_name_sha256"`
	ScriptSHA256      string `json:"script_sha256"`
	ToolIdentity      string `json:"tool_identity"`
	InputRevision     string `json:"input_revision"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	State             string `json:"state"`
	StartedUTC        string `json:"started_utc"`
	CompletedUTC      string `json:"completed_utc,omitempty"`
	ExitCode          *int   `json:"exit_code,omitempty"`
	OutputSHA256      string `json:"output_sha256,omitempty"`
	OutputTruncated   bool   `json:"output_truncated,omitempty"`
	CleanupState      string `json:"cleanup_state,omitempty"`
	Failure           string `json:"failure,omitempty"`
}

type ScriptReceiptStatus struct {
	Job            job.Job        `json:"job"`
	Receipt        *ScriptReceipt `json:"receipt,omitempty"`
	ReceiptFound   bool           `json:"receipt_found"`
	Reconciliation string         `json:"reconciliation"`
}

func ReadScriptReceipt(root string, jobs *job.Store, jobID, operationID string) (ScriptReceiptStatus, error) {
	absolute, err := filepath.Abs(root)
	if err != nil {
		return ScriptReceiptStatus{}, fmt.Errorf("resolve project root: %w", err)
	}
	return (&Manager{root: absolute}).ReadScriptReceipt(jobs, jobID, operationID)
}

func ReconcileScriptReceipt(ctx context.Context, root string, jobs *job.Store, jobID, operationID string) (ScriptReceiptStatus, error) {
	absolute, err := filepath.Abs(root)
	if err != nil {
		return ScriptReceiptStatus{}, fmt.Errorf("resolve project root: %w", err)
	}
	return (&Manager{root: absolute}).ReconcileScript(ctx, jobs, jobID, operationID)
}

func (m *Manager) scriptReceiptPath(operationID string) string {
	return filepath.Join(m.root, "state", "frida", "receipts", hashString(operationID)+".json")
}

func (m *Manager) writeScriptReceipt(receipt ScriptReceipt) error {
	body, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if len(body) > maxScriptReceiptBytes {
		return fmt.Errorf("Frida execution receipt exceeds %d bytes", maxScriptReceiptBytes)
	}
	return recordio.WriteFile(m.scriptReceiptPath(receipt.OperationID), body, 0o600)
}

func (m *Manager) ReadScriptReceipt(jobs *job.Store, jobID, operationID string) (ScriptReceiptStatus, error) {
	if jobs == nil {
		return ScriptReceiptStatus{}, errors.New("job store is required")
	}
	jobID = strings.TrimSpace(jobID)
	operationID = strings.TrimSpace(operationID)
	if jobID == "" || !scriptOperationIDPattern.MatchString(operationID) {
		return ScriptReceiptStatus{}, errors.New("job_id and valid operation_id are required")
	}
	value, err := jobs.Get(jobID)
	if err != nil {
		return ScriptReceiptStatus{}, err
	}
	if value.OperationID != operationID || value.Action != "frida_script_execute" {
		return ScriptReceiptStatus{}, errors.New("operation does not identify this Frida script job")
	}
	status := ScriptReceiptStatus{Job: value, Reconciliation: "none"}
	body, err := recordio.ReadFileLimit(m.scriptReceiptPath(operationID), maxScriptReceiptBytes)
	if errors.Is(err, os.ErrNotExist) {
		switch value.State {
		case job.StateRunning:
			status.Reconciliation = "check_running_lock"
		case job.StateApplied, job.StateUncertain:
			status.Reconciliation = "manual_review"
		}
		return status, nil
	}
	if err != nil {
		return ScriptReceiptStatus{}, err
	}
	var receipt ScriptReceipt
	if err := json.Unmarshal(body, &receipt); err != nil {
		return ScriptReceiptStatus{}, fmt.Errorf("decode Frida execution receipt: %w", err)
	}
	if err := validateScriptReceipt(value, receipt); err != nil {
		return ScriptReceiptStatus{}, err
	}
	status.Receipt = &receipt
	status.ReceiptFound = true
	switch value.State {
	case job.StateRunning:
		status.Reconciliation = "check_running_lock"
	case job.StateApplied:
		if receipt.State != "applied" {
			return ScriptReceiptStatus{}, errors.New("applied Frida Job does not have a matching applied receipt")
		}
	case job.StateUncertain:
		status.Reconciliation = "manual_review"
	}
	return status, nil
}

func (m *Manager) ReconcileScript(ctx context.Context, jobs *job.Store, jobID, operationID string) (ScriptReceiptStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	status, err := m.ReadScriptReceipt(jobs, jobID, operationID)
	if err != nil {
		return ScriptReceiptStatus{}, err
	}
	if status.Job.State != job.StateRunning {
		return status, nil
	}
	deviceHash, err := scriptDeviceHashFromTarget(status.Job.Target)
	if err != nil {
		return ScriptReceiptStatus{}, err
	}
	lockPath := filepath.Join(m.root, "state", "android", deviceHash, "operations", "frida-locks", deviceHash+".lock")
	release, err := recordio.AcquireContext(ctx, lockPath, 0)
	if errors.Is(err, recordio.ErrBusy) {
		status.Reconciliation = "in_flight"
		return status, nil
	}
	if err != nil {
		return ScriptReceiptStatus{}, fmt.Errorf("acquire Frida device execution lock for reconciliation: %w", err)
	}
	defer func() { _ = release() }()
	status, err = m.ReadScriptReceipt(jobs, jobID, operationID)
	if err != nil {
		return ScriptReceiptStatus{}, err
	}
	if status.Job.State != job.StateRunning {
		return status, nil
	}
	next := job.StateUncertain
	resultIdentity := ""
	cleanup := "Frida execution interrupted; target effect uncertain; manual reconciliation required"
	failure := "execution ended without a durable final receipt; do not replay"
	if status.Receipt != nil {
		if status.Receipt.OutputSHA256 != "" {
			resultIdentity = status.Receipt.OutputSHA256
		}
		if status.Receipt.State == "applied" {
			next = job.StateApplied
			cleanup = status.Receipt.CleanupState
			failure = ""
		} else if status.Receipt.Failure != "" {
			failure = status.Receipt.Failure
		}
	}
	updated, err := jobs.TransitionContext(ctx, job.TransitionRequest{
		JobID: status.Job.ID, OperationID: operationID, To: next,
		ResultIdentity: resultIdentity, CleanupState: cleanup, Failure: failure,
	})
	if err != nil {
		return ScriptReceiptStatus{}, fmt.Errorf("reconcile Frida job without replay: %w", err)
	}
	return m.ReadScriptReceipt(jobs, updated.ID, operationID)
}

func validateScriptReceipt(value job.Job, receipt ScriptReceipt) error {
	if receipt.SchemaVersion != scriptReceiptSchema ||
		receipt.JobID != value.ID || receipt.OperationID != value.OperationID ||
		receipt.EngagementID != value.EngagementID || receipt.Target != value.Target ||
		receipt.ToolIdentity != value.ToolIdentity || receipt.InputRevision != value.InputRevision ||
		value.EffectClass != "active network interaction" {
		return errors.New("Frida receipt identity does not match the durable job")
	}
	if !isSHA256(receipt.DeviceSHA256) || !isSHA256(receipt.ProcessNameSHA256) ||
		!isSHA256(receipt.ScriptSHA256) || !isSHA256(receipt.ToolIdentity) ||
		receipt.PID == 0 || receipt.TimeoutSeconds < 1 || receipt.TimeoutSeconds > int(MaxTimeout/time.Second) {
		return errors.New("Frida receipt contains invalid device, process, script, tool or timeout identity")
	}
	expectedTarget := fmt.Sprintf("frida-process:%s:pid:%d:name:%s", receipt.DeviceSHA256, receipt.PID, receipt.ProcessNameSHA256)
	if receipt.Target != expectedTarget ||
		receipt.InputRevision != scriptInputRevision(receipt.ScriptSHA256, receipt.PID, receipt.ProcessNameSHA256, receipt.TimeoutSeconds) {
		return errors.New("Frida receipt target or input revision does not match its evidence hashes")
	}
	if _, err := time.Parse(time.RFC3339Nano, receipt.StartedUTC); err != nil {
		return errors.New("Frida receipt has an invalid start timestamp")
	}
	switch receipt.State {
	case "started":
		if receipt.CompletedUTC != "" || receipt.ExitCode != nil || receipt.OutputSHA256 != "" {
			return errors.New("started Frida receipt unexpectedly contains completion data")
		}
	case "applied", "uncertain":
		if _, err := time.Parse(time.RFC3339Nano, receipt.CompletedUTC); err != nil ||
			receipt.ExitCode == nil || !isSHA256(receipt.OutputSHA256) {
			return errors.New("completed Frida receipt is missing valid completion evidence")
		}
		if receipt.State == "applied" && (*receipt.ExitCode != 0 || receipt.OutputTruncated || receipt.Failure != "") {
			return errors.New("applied Frida receipt contradicts its exit, truncation or failure evidence")
		}
		if receipt.State == "uncertain" && receipt.Failure == "" {
			return errors.New("uncertain Frida receipt must explain why the result is uncertain")
		}
	default:
		return errors.New("Frida receipt has an unsupported state")
	}
	if len(receipt.Failure) > 2048 || len(receipt.CleanupState) > 512 {
		return errors.New("Frida receipt diagnostic exceeds its size limit")
	}
	return nil
}

func boundedDiagnostic(value string, maxBytes int) string {
	value = strings.ToValidUTF8(strings.TrimSpace(value), "?")
	for len(value) > maxBytes {
		_, size := utf8.DecodeLastRuneInString(value[:maxBytes])
		if size == 0 {
			return ""
		}
		value = value[:maxBytes-size]
	}
	return value
}

func scriptDeviceHashFromTarget(target string) (string, error) {
	parts := strings.Split(strings.TrimSpace(target), ":")
	if len(parts) != 6 || parts[0] != "frida-process" || parts[2] != "pid" ||
		parts[4] != "name" || !isSHA256(parts[1]) || !isSHA256(parts[5]) {
		return "", errors.New("Frida Job target is not a valid device/process identity")
	}
	pid, err := strconv.ParseUint(parts[3], 10, 32)
	if err != nil || pid == 0 {
		return "", errors.New("Frida Job target contains an invalid PID")
	}
	return parts[1], nil
}

func redactFridaDiagnostic(value, deviceID, processName string) string {
	if len(processName) > len(deviceID) {
		value = strings.ReplaceAll(value, processName, "[process]")
		value = strings.ReplaceAll(value, deviceID, "[device]")
	} else {
		value = strings.ReplaceAll(value, deviceID, "[device]")
		value = strings.ReplaceAll(value, processName, "[process]")
	}
	return boundedDiagnostic(value, 2048)
}
