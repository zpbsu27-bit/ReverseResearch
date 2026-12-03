package fridainspect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"reverseresearch/internal/androidinspect"
	"reverseresearch/internal/job"
	"reverseresearch/internal/recordio"
)

const (
	maxScriptBytes       = 1 << 20
	maxDisplayedOutput   = 64 << 10
	defaultScriptTimeout = 10
)

var scriptOperationIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$`)

type ScriptPlanRequest struct {
	OperationID    string `json:"operation_id"`
	EngagementID   string `json:"engagement_id"`
	DeviceID       string `json:"device_id"`
	PID            uint32 `json:"pid"`
	ProcessName    string `json:"process_name"`
	ScriptPath     string `json:"script_path"`
	ExpectedSHA256 string `json:"expected_sha256"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

type ScriptPlan struct {
	Job               job.Job `json:"job"`
	EngagementTarget  string  `json:"engagement_target"`
	DeviceSHA256      string  `json:"device_sha256"`
	PID               uint32  `json:"pid"`
	ProcessNameSHA256 string  `json:"process_name_sha256"`
	ScriptSHA256      string  `json:"script_sha256"`
	TimeoutSeconds    int     `json:"timeout_seconds"`
}

type ScriptExecuteRequest struct {
	JobID             string `json:"job_id"`
	OperationID       string `json:"operation_id"`
	DeviceID          string `json:"device_id"`
	PID               uint32 `json:"pid"`
	ProcessName       string `json:"process_name"`
	ExpectedScriptSHA string `json:"expected_script_sha256"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
}

type ScriptExecution struct {
	Job               job.Job       `json:"job"`
	EngagementTarget  string        `json:"engagement_target"`
	DeviceSHA256      string        `json:"device_sha256"`
	PID               uint32        `json:"pid"`
	ProcessNameSHA256 string        `json:"process_name_sha256"`
	ScriptSHA256      string        `json:"script_sha256"`
	TimeoutSeconds    int           `json:"timeout_seconds"`
	ExitCode          int           `json:"exit_code"`
	Stdout            string        `json:"stdout,omitempty"`
	Stderr            string        `json:"stderr,omitempty"`
	OutputSHA256      string        `json:"output_sha256"`
	OutputTruncated   bool          `json:"output_truncated"`
	Receipt           ScriptReceipt `json:"receipt"`
}

func DeviceTargetRef(deviceID string) string {
	return "frida-device:" + hashString(strings.TrimSpace(deviceID))
}

func (m *Manager) PlanScript(ctx context.Context, jobs *job.Store, request ScriptPlanRequest) (ScriptPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if jobs == nil {
		return ScriptPlan{}, errors.New("job store is required")
	}
	request.OperationID = strings.TrimSpace(request.OperationID)
	request.EngagementID = strings.TrimSpace(request.EngagementID)
	request.DeviceID = strings.TrimSpace(request.DeviceID)
	request.ProcessName = strings.TrimSpace(request.ProcessName)
	request.ScriptPath = strings.TrimSpace(request.ScriptPath)
	request.ExpectedSHA256 = strings.ToLower(strings.TrimSpace(request.ExpectedSHA256))
	if !scriptOperationIDPattern.MatchString(request.OperationID) {
		return ScriptPlan{}, errors.New("operation_id is required and contains unsupported characters")
	}
	if request.EngagementID == "" || request.DeviceID == "" || request.PID == 0 || request.ProcessName == "" {
		return ScriptPlan{}, errors.New("engagement_id, device_id, pid and process_name are required")
	}
	if len(request.ProcessName) > 512 || strings.ContainsAny(request.ProcessName, "\x00\r\n") {
		return ScriptPlan{}, errors.New("process_name must be a bounded single-line value")
	}
	if !isSHA256(request.ExpectedSHA256) {
		return ScriptPlan{}, errors.New("expected_sha256 must be a 64-character lowercase SHA-256")
	}
	if request.TimeoutSeconds == 0 {
		request.TimeoutSeconds = defaultScriptTimeout
	}
	if request.TimeoutSeconds < 1 || request.TimeoutSeconds > int(MaxTimeout/time.Second) {
		return ScriptPlan{}, fmt.Errorf("timeout_seconds must be between 1 and %d", int(MaxTimeout/time.Second))
	}

	device, err := m.findDevice(ctx, request.DeviceID)
	if err != nil {
		return ScriptPlan{}, err
	}
	if err := m.requireProcess(ctx, request.DeviceID, request.PID, request.ProcessName); err != nil {
		return ScriptPlan{}, err
	}
	workspace, err := androidinspect.PrepareWorkspace(m.root, request.DeviceID)
	if err != nil {
		return ScriptPlan{}, fmt.Errorf("prepare Frida device workspace: %w", err)
	}
	scriptBody, err := readWorkspaceScript(workspace.ScriptsPath, request.ScriptPath)
	if err != nil {
		return ScriptPlan{}, err
	}
	scriptHash := hashBytes(scriptBody)
	if scriptHash != request.ExpectedSHA256 {
		return ScriptPlan{}, fmt.Errorf("script SHA-256 mismatch: got %s want %s", scriptHash, request.ExpectedSHA256)
	}
	if err := writeStagedScript(stagedScriptPath(workspace, request.OperationID), scriptBody, scriptHash); err != nil {
		return ScriptPlan{}, err
	}

	processHash := hashString(request.ProcessName)
	target := ProcessTargetRef(request.DeviceID, request.PID, request.ProcessName)
	effectClass := "active network interaction"
	inputRevision := scriptInputRevision(scriptHash, request.PID, processHash, request.TimeoutSeconds)
	planned, err := jobs.PlanContext(ctx, job.PlanRequest{
		OperationID: request.OperationID, EngagementID: request.EngagementID,
		Target: target, Action: "frida_script_execute", EffectClass: effectClass,
		ToolIdentity: m.hostIdentity, InputRevision: inputRevision,
	})
	if err != nil {
		return ScriptPlan{}, err
	}
	if planned.Target != target || planned.Action != "frida_script_execute" ||
		planned.ToolIdentity != m.hostIdentity || planned.InputRevision != inputRevision {
		return ScriptPlan{}, errors.New("existing job does not match the requested Frida script plan")
	}
	return ScriptPlan{
		Job: planned, EngagementTarget: target, DeviceSHA256: device.IDSHA256,
		PID: request.PID, ProcessNameSHA256: processHash, ScriptSHA256: scriptHash,
		TimeoutSeconds: request.TimeoutSeconds,
	}, nil
}

func (m *Manager) PrepareScript(ctx context.Context, jobs *job.Store, jobID, operationID, deviceID string, pid uint32, processName string) (job.Job, error) {
	if jobs == nil {
		return job.Job{}, errors.New("job store is required")
	}
	jobID = strings.TrimSpace(jobID)
	operationID = strings.TrimSpace(operationID)
	deviceID = strings.TrimSpace(deviceID)
	processName = strings.TrimSpace(processName)
	value, err := jobs.Get(jobID)
	if err != nil {
		return job.Job{}, err
	}
	if value.OperationID != operationID || value.Target != ProcessTargetRef(deviceID, pid, processName) {
		return job.Job{}, errors.New("Frida prepare request does not match the planned device/process identity")
	}
	if value.State == job.StatePrepared {
		return value, nil
	}
	if value.State != job.StatePlanned {
		return job.Job{}, fmt.Errorf("Frida job state is %s; only planned jobs can be prepared", value.State)
	}
	if err := m.requireProcess(ctx, deviceID, pid, processName); err != nil {
		return job.Job{}, err
	}
	return jobs.PrepareContext(ctx, jobID, operationID)
}

func (m *Manager) ExecuteScript(ctx context.Context, jobs *job.Store, request ScriptExecuteRequest) (ScriptExecution, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if jobs == nil {
		return ScriptExecution{}, errors.New("job store is required")
	}
	request.JobID = strings.TrimSpace(request.JobID)
	request.OperationID = strings.TrimSpace(request.OperationID)
	request.DeviceID = strings.TrimSpace(request.DeviceID)
	request.ProcessName = strings.TrimSpace(request.ProcessName)
	request.ExpectedScriptSHA = strings.ToLower(strings.TrimSpace(request.ExpectedScriptSHA))
	if request.JobID == "" || !scriptOperationIDPattern.MatchString(request.OperationID) ||
		request.DeviceID == "" || request.PID == 0 || request.ProcessName == "" ||
		!isSHA256(request.ExpectedScriptSHA) {
		return ScriptExecution{}, errors.New("job_id, valid operation_id, device_id, pid, process_name and expected_script_sha256 are required")
	}
	if request.TimeoutSeconds < 1 || request.TimeoutSeconds > int(MaxTimeout/time.Second) {
		return ScriptExecution{}, fmt.Errorf("timeout_seconds must be between 1 and %d", int(MaxTimeout/time.Second))
	}

	workspace, err := androidinspect.PrepareWorkspace(m.root, request.DeviceID)
	if err != nil {
		return ScriptExecution{}, err
	}
	// Serialize Frida sessions per device so concurrent scripts cannot race target state.
	lockPath := fridaDeviceLockPath(m.root, request.DeviceID)
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return ScriptExecution{}, err
	}
	release, err := recordio.AcquireContext(ctx, lockPath, 10*time.Second)
	if err != nil {
		return ScriptExecution{}, err
	}
	defer func() { _ = release() }()

	value, err := jobs.Get(request.JobID)
	if err != nil {
		return ScriptExecution{}, err
	}
	if value.OperationID != request.OperationID {
		return ScriptExecution{}, errors.New("operation_id does not own this Frida job")
	}
	if value.State != job.StatePrepared {
		return ScriptExecution{}, fmt.Errorf("Frida job state is %s; only prepared jobs can execute and operations are never replayed", value.State)
	}
	device, err := m.findDevice(ctx, request.DeviceID)
	if err != nil {
		return ScriptExecution{}, err
	}
	if err := m.requireProcess(ctx, request.DeviceID, request.PID, request.ProcessName); err != nil {
		return ScriptExecution{}, err
	}
	target := ProcessTargetRef(request.DeviceID, request.PID, request.ProcessName)
	processHash := hashString(request.ProcessName)
	scriptHash := request.ExpectedScriptSHA
	inputRevision := scriptInputRevision(scriptHash, request.PID, processHash, request.TimeoutSeconds)
	effectClass := "active network interaction"
	if value.Target != target || value.Action != "frida_script_execute" ||
		value.EffectClass != effectClass || value.ToolIdentity != m.hostIdentity ||
		value.InputRevision != inputRevision {
		return ScriptExecution{}, errors.New("Frida execution request does not match the prepared job identity")
	}

	stagedPath := stagedScriptPath(workspace, request.OperationID)
	if err := verifyStagedScript(stagedPath, scriptHash); err != nil {
		return ScriptExecution{}, err
	}
	running, err := jobs.TransitionContext(ctx, job.TransitionRequest{
		JobID: request.JobID, OperationID: request.OperationID, To: job.StateRunning,
	})
	if err != nil {
		return ScriptExecution{}, fmt.Errorf("Frida job could not enter authorized running state: %w", err)
	}

	startedUTC := time.Now().UTC().Format(time.RFC3339Nano)
	receipt := ScriptReceipt{
		SchemaVersion: scriptReceiptSchema, JobID: running.ID, OperationID: running.OperationID,
		EngagementID: running.EngagementID, Target: target, DeviceSHA256: device.IDSHA256,
		PID: request.PID, ProcessNameSHA256: processHash, ScriptSHA256: scriptHash,
		ToolIdentity: running.ToolIdentity, InputRevision: running.InputRevision,
		TimeoutSeconds: request.TimeoutSeconds, State: "started", StartedUTC: startedUTC,
	}
	if err := m.writeScriptReceipt(receipt); err != nil {
		failure := "script was not launched because the durable started receipt could not be written: " + boundedDiagnostic(err.Error(), 2048)
		failed, transitionErr := jobs.TransitionContext(ctx, job.TransitionRequest{
			JobID: request.JobID, OperationID: request.OperationID, To: job.StateFailed,
			CleanupState: "Frida CLI was not launched; started receipt persistence failed", Failure: failure,
		})
		if transitionErr != nil {
			return ScriptExecution{}, errors.Join(fmt.Errorf("Frida script was not launched; job remains %s: %w", running.State, err), transitionErr)
		}
		return ScriptExecution{Job: failed, EngagementTarget: target, DeviceSHA256: device.IDSHA256,
			PID: request.PID, ProcessNameSHA256: processHash, ScriptSHA256: scriptHash,
			TimeoutSeconds: request.TimeoutSeconds, Receipt: receipt}, fmt.Errorf("Frida script was not launched: %w", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(request.TimeoutSeconds+5)*time.Second)
	defer cancel()
	args := []string{
		"-D", request.DeviceID,
		"-p", strconv.FormatUint(uint64(request.PID), 10),
		"-l", stagedPath,
		"-q", "-t", strconv.Itoa(request.TimeoutSeconds),
		"--no-auto-reload", "--exit-on-error",
	}
	commandArgs := append([]string{"-c", "from frida_tools.repl import main; main()"}, args...)
	result := m.run(runCtx, m.interpreterPath, commandArgs, maxOutputBytes, 64<<10, m.root)
	outputDigest := sha256.Sum256(append(append([]byte(nil), result.Stdout...), result.Stderr...))
	outputHash := hex.EncodeToString(outputDigest[:])
	success := result.Err == nil && result.ExitCode == 0 && !result.Truncated
	nextState := job.StateUncertain
	cleanupState := "frida-cli-exited-with-error; target effect uncertain; manual reconciliation required"
	failure := ""
	if success {
		nextState = job.StateApplied
		cleanupState = "frida-cli-exited; script not eternalized; target process not killed"
	} else if result.Err != nil {
		failure = redactFridaDiagnostic(result.Err.Error(), request.DeviceID, request.ProcessName)
	} else if result.Truncated {
		failure = "Frida output exceeded the configured capture limit"
	} else {
		failure = fmt.Sprintf("Frida CLI exited with code %d", result.ExitCode)
	}

	exitCode := result.ExitCode
	receipt.State = string(nextState)
	receipt.CompletedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	receipt.ExitCode = &exitCode
	receipt.OutputSHA256 = outputHash
	receipt.OutputTruncated = result.Truncated
	receipt.CleanupState = boundedDiagnostic(cleanupState, 512)
	receipt.Failure = boundedDiagnostic(failure, 2048)
	if receiptWriteErr := m.writeScriptReceipt(receipt); receiptWriteErr != nil {
		nextState = job.StateUncertain
		cleanupState = "Frida execution result could not be durably receipted; target effect uncertain; do not replay"
		failure = boundedDiagnostic("execution result captured but durable receipt write failed: "+receiptWriteErr.Error(), 2048)
		receipt.State = string(job.StateUncertain)
		receipt.CleanupState = boundedDiagnostic(cleanupState, 512)
		receipt.Failure = failure
	}

	completed, transitionErr := jobs.TransitionContext(ctx, job.TransitionRequest{
		JobID: request.JobID, OperationID: request.OperationID, To: nextState,
		ResultIdentity: outputHash, CleanupState: cleanupState, Failure: failure,
	})
	if transitionErr != nil {
		return ScriptExecution{}, fmt.Errorf("Frida execution may have affected the target; final receipt was persisted where possible, job remains %s and must not be replayed: %w", running.State, transitionErr)
	}
	stdout, stdoutCut := displayPrefix(result.Stdout, maxDisplayedOutput)
	stderr, stderrCut := displayPrefix(result.Stderr, maxDisplayedOutput)
	return ScriptExecution{
		Job: completed, EngagementTarget: target, DeviceSHA256: device.IDSHA256,
		PID: request.PID, ProcessNameSHA256: processHash, ScriptSHA256: scriptHash,
		TimeoutSeconds: request.TimeoutSeconds, ExitCode: result.ExitCode,
		Stdout: stdout, Stderr: stderr, OutputSHA256: outputHash,
		OutputTruncated: result.Truncated || stdoutCut || stderrCut, Receipt: receipt,
	}, nil
}

func (m *Manager) findDevice(ctx context.Context, deviceID string) (Device, error) {
	devices, err := m.Devices(ctx)
	if err != nil {
		return Device{}, err
	}
	for _, device := range devices {
		if device.ID == deviceID {
			return device, nil
		}
	}
	return Device{}, fmt.Errorf("Frida device %q is not present in the current device list", deviceID)
}

func (m *Manager) requireProcess(ctx context.Context, deviceID string, pid uint32, processName string) error {
	processes, err := m.Processes(ctx, deviceID)
	if err != nil {
		return err
	}
	for _, process := range processes {
		if process.PID == pid && process.Name == processName {
			return nil
		}
	}
	return fmt.Errorf("Frida process identity changed or is absent: pid=%d process_name=%q", pid, processName)
}

func scriptInputRevision(scriptSHA string, pid uint32, processNameSHA string, timeoutSeconds int) string {
	return hashString(fmt.Sprintf("script=%s|pid=%d|process=%s|timeout=%d", scriptSHA, pid, processNameSHA, timeoutSeconds))
}

func fridaDeviceLockPath(root, deviceID string) string {
	deviceHash := hashString(strings.TrimSpace(deviceID))
	return filepath.Join(root, "state", "android", deviceHash, "operations", "frida-locks", deviceHash+".lock")
}

func stagedScriptPath(workspace androidinspect.Workspace, operationID string) string {
	return filepath.Join(workspace.OperationPath, "frida-scripts", hashString(operationID)+".js")
}

func readWorkspaceScript(scriptsRoot, scriptPath string) ([]byte, error) {
	if !filepath.IsAbs(scriptPath) {
		return nil, errors.New("script_path must be absolute and inside this device workspace scripts directory")
	}
	rootInfo, err := os.Lstat(scriptsRoot)
	if err != nil || !rootInfo.IsDir() {
		return nil, errors.New("device scripts path is not a regular directory")
	}
	base, err := filepath.EvalSymlinks(scriptsRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve device scripts directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(scriptPath)
	if err != nil {
		return nil, fmt.Errorf("resolve script_path: %w", err)
	}
	relative, err := filepath.Rel(base, resolved)
	if err != nil || relative == "." || relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, errors.New("script_path must stay inside this device workspace scripts directory")
	}
	info, err := os.Lstat(scriptPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxScriptBytes {
		return nil, fmt.Errorf("script must be a bounded regular file between 1 and %d bytes", maxScriptBytes)
	}
	body, err := os.ReadFile(resolved)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body) > maxScriptBytes {
		return nil, fmt.Errorf("script size is outside the 1..%d byte limit", maxScriptBytes)
	}
	return body, nil
}

func writeStagedScript(path string, body []byte, expectedSHA string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() {
		return errors.New("Frida staged-script directory is not a regular directory")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return verifyStagedScript(path, expectedSHA)
	}
	if err != nil {
		return err
	}
	_, writeErr := file.Write(body)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(path)
		return err
	}
	return verifyStagedScript(path, expectedSHA)
}

func verifyStagedScript(path, expectedSHA string) error {
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dirInfo.IsDir() {
		return errors.New("staged Frida script directory is not a regular directory")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxScriptBytes {
		return errors.New("staged Frida script is not a bounded regular file")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if hashBytes(body) != expectedSHA {
		return errors.New("staged Frida script SHA-256 mismatch; refusing execution")
	}
	return nil
}

func displayPrefix(body []byte, limit int) (string, bool) {
	if len(body) <= limit {
		return string(body), false
	}
	return string(body[:limit]), true
}

func hashBytes(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
