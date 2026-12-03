package fridainspect

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"reverseresearch/internal/androidinspect"
	"reverseresearch/internal/engagement"
	"reverseresearch/internal/job"
	"reverseresearch/internal/recordio"
	"reverseresearch/internal/toolindex"
	"reverseresearch/internal/toolprocess"
)

func TestParseDevices(t *testing.T) {
	got, err := parseDevices([]byte("Id      Type    Name          OS\r\n--      ----    ----          --\r\nlocal   local   Local System  Linux\r\nusb:123  usb     Pixel 8       Android 15\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Device{{ID: "local", IDSHA256: hashString("local"), Type: "local", Name: "Local System", OS: "Linux"}, {ID: "usb:123", IDSHA256: hashString("usb:123"), Type: "usb", Name: "Pixel 8", OS: "Android 15"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("devices=%+v want=%+v", got, want)
	}
}

func TestParseProcesses(t *testing.T) {
	got, err := parseProcesses([]byte(`[{"pid":1234,"name":"com.example app"},{"pid":5678,"name":"system_server"},{"pid":1234,"name":"duplicate"}]`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Process{{PID: 1234, Name: "com.example app"}, {PID: 5678, Name: "system_server"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("processes=%+v want=%+v", got, want)
	}
}

func TestManagerEnumeratesDevicesAndRequiresListedDeviceForProcessQuery(t *testing.T) {
	var calls [][]string
	run := func(_ context.Context, executable string, args []string, _, _ int, _ string) toolprocess.Result {
		calls = append(calls, append([]string{executable}, args...))
		if executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.lsd import main; main()" {
			return toolprocess.Result{Stdout: []byte("Id              Type    Name          OS\nusb:device-1    usb     Test Phone    Android 15\n"), ExitCode: 0}
		}
		if executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.ps import main; main()" {
			return toolprocess.Result{Stdout: []byte(`[{"pid":1234,"name":"com.example.app"}]`), ExitCode: 0}
		}
		return toolprocess.Result{ExitCode: 1, Err: errors.New("unexpected executable")}
	}
	manager := newManager(".", "devices.exe", "ps.exe", run, time.Second)
	devices, err := manager.Devices(context.Background())
	if err != nil || len(devices) != 1 || devices[0].ID != "usb:device-1" {
		t.Fatalf("devices=%+v err=%v", devices, err)
	}
	processes, err := manager.Processes(context.Background(), "usb:device-1")
	if err != nil || len(processes) != 1 || processes[0].PID != 1234 ||
		processes[0].TargetRef != ProcessTargetRef("usb:device-1", 1234, "com.example.app") {
		t.Fatalf("processes=%+v err=%v", processes, err)
	}
	if len(calls) != 3 || !reflect.DeepEqual(calls[2][1:], []string{"-c", "from frida_tools.ps import main; main()", "-D", "usb:device-1", "-j"}) {
		t.Fatalf("calls=%v", calls)
	}
}

func TestManagerRejectsUnlistedAndMultilineDeviceIDs(t *testing.T) {
	run := func(_ context.Context, executable string, args []string, _, _ int, _ string) toolprocess.Result {
		if executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.lsd import main; main()" {
			return toolprocess.Result{Stdout: []byte("Id       Type    Name          OS\nlocal    local   Local System  Linux\n"), ExitCode: 0}
		}
		return toolprocess.Result{Stdout: []byte(`[{"pid":1,"name":"init"}]`), ExitCode: 0}
	}
	manager := newManager(".", "devices.exe", "ps.exe", run, time.Second)
	if _, err := manager.Processes(context.Background(), "not-listed"); err == nil {
		t.Fatal("unlisted device should be rejected")
	}
	if _, err := manager.Processes(context.Background(), "local\n-D other"); err == nil {
		t.Fatal("multiline device ID should be rejected")
	}
}

func TestNewRequiresVerifiedFridaRuntimeProfile(t *testing.T) {
	index := toolindex.Index{Tools: []toolindex.Tool{{
		Name: "frida", Available: true, HealthStatus: "identity-unverified", IdentityError: "server hash mismatch",
	}}}
	if _, err := New(".", index); err == nil {
		t.Fatal("unverified Frida profile should be rejected")
	}
}

func TestNewUsesVerifiedCLIArtifacts(t *testing.T) {
	index := toolindex.Index{Tools: []toolindex.Tool{{
		Name: "frida", Available: true, HealthStatus: "runtime-profile-present", Path: "C:\\tools\\frida.exe",
		RuntimeKind: "python-cli", InterpreterPath: "C:\\tools\\python.exe",
		ExecutableIdentity: toolindex.ExecutableIdentity{SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		RuntimeArtifacts: []toolindex.RuntimeArtifact{
			{Role: "python-runtime", Path: "C:\\tools\\python.exe", SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Size: 1},
			{Role: "python-site-packages", Path: "C:\\tools\\Lib\\site-packages", SHA256: "1111111111111111111111111111111111111111111111111111111111111111", Size: 2},
			{Role: "frida-server-android-arm64", Path: "C:\\tools\\arm64\\frida-server", SHA256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", Size: 1},
			{Role: "frida-server-android-arm", Path: "C:\\tools\\arm\\frida-server", SHA256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", Size: 1},
			{Role: "frida-server-android-x86_64", Path: "C:\\tools\\x86_64\\frida-server", SHA256: "1212121212121212121212121212121212121212121212121212121212121212", Size: 1},
			{Role: "frida-cli-frida-ls-devices", Path: "C:\\tools\\frida-ls-devices.exe", SHA256: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", Size: 1},
			{Role: "frida-cli-frida-ps", Path: "C:\\tools\\frida-ps.exe", SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", Size: 1},
		},
	}}}
	manager, err := New(".", index)
	if err != nil {
		t.Fatal(err)
	}
	if manager.devicesPath != "C:\\tools\\frida-ls-devices.exe" || manager.processesPath != "C:\\tools\\frida-ps.exe" || manager.interpreterPath != "C:\\tools\\python.exe" {
		t.Fatalf("manager=%+v", manager)
	}
}

func TestParseProcessesRejectsMalformedAndInvalidRows(t *testing.T) {
	for _, body := range [][]byte{
		[]byte("{\"pid\":1,\"name\":\"init\"}"),
		[]byte("[{\"pid\":0,\"name\":\"init\"}]"),
		[]byte("[{\"pid\":4294967296,\"name\":\"init\"}]"),
		[]byte("[{\"pid\":1,\"name\":\"\"}]"),
		[]byte("not-json"),
	} {
		if _, err := parseProcesses(body); err == nil {
			t.Fatalf("invalid process payload accepted: %s", body)
		}
	}
}

func TestParseDevicesPreservesNameAndOSColumns(t *testing.T) {
	got, err := parseDevices([]byte("Id        Type    Name              OS\nusb:1     usb     Pixel 8 Pro       Android 15\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "Pixel 8 Pro" || got[0].OS != "Android 15" {
		t.Fatalf("device columns were not preserved: %+v", got)
	}
}

func newScriptTestHarness(t *testing.T, deviceType, networkMode string, failExecution bool) (*Manager, *job.Store, ScriptPlanRequest, *[]string) {
	t.Helper()
	root := t.TempDir()
	deviceID := "usb:device-1"
	workspace, err := androidinspect.PrepareWorkspace(root, deviceID)
	if err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(workspace.ScriptsPath, "probe.js")
	scriptBody := []byte("Java.perform(function () { send('probe'); });\n")
	if err := os.WriteFile(scriptPath, scriptBody, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := engagement.New(filepath.Join(root, "state", "research"))
	if err != nil {
		t.Fatal(err)
	}
	scope := engagement.Scope{
		Targets:        []string{ProcessTargetRef(deviceID, 1234, "com.example.app")},
		AllowedActions: []string{"frida_script_execute"},
		Authorization:  engagement.Authorization{Status: "granted"},
		NetworkProfile: engagement.NetworkProfile{Mode: networkMode},
	}
	eng, err := store.Create(engagement.CreateRequest{
		Organization: "test-lab", Operator: "test-operator", Scope: scope,
	})
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := job.New(filepath.Join(root, "state", "jobs"), store)
	if err != nil {
		t.Fatal(err)
	}

	var calls []string
	run := func(_ context.Context, executable string, args []string, _, _ int, _ string) toolprocess.Result {
		calls = append(calls, executable+" "+strings.Join(args, " "))
		switch {
		case executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.lsd import main; main()":
			body := "Id              Type    Name          OS\nusb:device-1    " + deviceType + "    Test Phone    Android 15\n"
			return toolprocess.Result{Stdout: []byte(body), ExitCode: 0}
		case executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.ps import main; main()":
			return toolprocess.Result{Stdout: []byte("[{\"pid\":1234,\"name\":\"com.example.app\"}]"), ExitCode: 0}
		case executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.repl import main; main()":
			if failExecution {
				return toolprocess.Result{Stdout: []byte("partial"), Stderr: []byte("script error"), ExitCode: 1, Err: errors.New("script failed for usb:device-1 com.example.app")}
			}
			return toolprocess.Result{Stdout: []byte("script complete"), ExitCode: 0}
		default:
			return toolprocess.Result{ExitCode: 1, Err: errors.New("unexpected executable")}
		}
	}
	manager := newManager(root, "devices.exe", "ps.exe", run, time.Second)
	request := ScriptPlanRequest{
		OperationID: "frida-script-op-1", EngagementID: eng.ID, DeviceID: deviceID,
		PID: 1234, ProcessName: "com.example.app", ScriptPath: scriptPath,
		ExpectedSHA256: hashBytes(scriptBody), TimeoutSeconds: 5,
	}
	return manager, jobs, request, &calls
}

func TestFridaScriptRequiresPlanPrepareAndRunsOnce(t *testing.T) {
	manager, jobs, planRequest, calls := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, planRequest)
	if err != nil {
		t.Fatal(err)
	}
	if planned.Job.State != job.StatePlanned || planned.EngagementTarget != ProcessTargetRef(planRequest.DeviceID, planRequest.PID, planRequest.ProcessName) {
		t.Fatalf("plan=%+v", planned)
	}
	prepared, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, planRequest.OperationID, planRequest.DeviceID, planRequest.PID, planRequest.ProcessName)
	if err != nil || prepared.State != job.StatePrepared {
		t.Fatalf("prepare=%+v err=%v", prepared, err)
	}
	retried, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, planRequest.OperationID, planRequest.DeviceID, planRequest.PID, planRequest.ProcessName)
	if err != nil || retried.ID != prepared.ID || retried.State != job.StatePrepared {
		t.Fatalf("idempotent prepare retry=%+v err=%v", retried, err)
	}
	execution, err := manager.ExecuteScript(context.Background(), jobs, ScriptExecuteRequest{
		JobID: planned.Job.ID, OperationID: planRequest.OperationID, DeviceID: planRequest.DeviceID,
		PID: planRequest.PID, ProcessName: planRequest.ProcessName,
		ExpectedScriptSHA: planRequest.ExpectedSHA256, TimeoutSeconds: planRequest.TimeoutSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	if execution.Job.State != job.StateApplied || execution.ExitCode != 0 || execution.OutputSHA256 == "" ||
		execution.Receipt.State != "applied" || execution.Receipt.OutputSHA256 != execution.OutputSHA256 {
		t.Fatalf("execution=%+v", execution)
	}
	receiptStatus, err := manager.ReadScriptReceipt(jobs, planned.Job.ID, planRequest.OperationID)
	if err != nil || !receiptStatus.ReceiptFound || receiptStatus.Receipt == nil ||
		receiptStatus.Job.State != job.StateApplied || receiptStatus.Receipt.State != "applied" {
		t.Fatalf("durable receipt=%+v err=%v", receiptStatus, err)
	}
	receiptBody, err := os.ReadFile(manager.scriptReceiptPath(planRequest.OperationID))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(receiptBody), planRequest.DeviceID) || strings.Contains(string(receiptBody), planRequest.ProcessName) {
		t.Fatal("durable receipt must not contain raw device or process identifiers")
	}
	fridaCalls := 0
	for _, call := range *calls {
		if strings.Contains(call, "from frida_tools.repl import main; main()") {
			fridaCalls++
			for _, required := range []string{"-D usb:device-1", "-p 1234", "-q -t 5", "--no-auto-reload", "--exit-on-error"} {
				if !strings.Contains(call, required) {
					t.Fatalf("Frida command missing %q: %s", required, call)
				}
			}
			for _, forbidden := range []string{"-f ", "--eternalize", "--kill-on-exit"} {
				if strings.Contains(call, forbidden) {
					t.Fatalf("Frida command unexpectedly contains %q: %s", forbidden, call)
				}
			}
		}
	}
	if fridaCalls != 1 {
		t.Fatalf("Frida execution count=%d calls=%v", fridaCalls, *calls)
	}
	if _, err := manager.ExecuteScript(context.Background(), jobs, ScriptExecuteRequest{
		JobID: planned.Job.ID, OperationID: planRequest.OperationID, DeviceID: planRequest.DeviceID,
		PID: planRequest.PID, ProcessName: planRequest.ProcessName,
		ExpectedScriptSHA: planRequest.ExpectedSHA256, TimeoutSeconds: planRequest.TimeoutSeconds,
	}); err == nil {
		t.Fatal("applied script job must not replay")
	}
}

func TestFridaScriptPrepareEnforcesEngagementNetworkScope(t *testing.T) {
	manager, jobs, planRequest, calls := newScriptTestHarness(t, "usb", "offline", false)
	planned, err := manager.PlanScript(context.Background(), jobs, planRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, planRequest.OperationID, planRequest.DeviceID, planRequest.PID, planRequest.ProcessName); err == nil ||
		!strings.Contains(err.Error(), "offline network profile") {
		t.Fatalf("offline engagement allowed remote Frida execution: %v", err)
	}
	for _, call := range *calls {
		if strings.Contains(call, "from frida_tools.repl import main; main()") {
			t.Fatalf("script executed before scope approval: %v", calls)
		}
	}
}

func TestFridaScriptFailureBecomesUncertainAndCannotReplay(t *testing.T) {
	manager, jobs, planRequest, calls := newScriptTestHarness(t, "usb", "lab_only", true)
	planned, err := manager.PlanScript(context.Background(), jobs, planRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, planRequest.OperationID, planRequest.DeviceID, planRequest.PID, planRequest.ProcessName); err != nil {
		t.Fatal(err)
	}
	execution, err := manager.ExecuteScript(context.Background(), jobs, ScriptExecuteRequest{
		JobID: planned.Job.ID, OperationID: planRequest.OperationID, DeviceID: planRequest.DeviceID,
		PID: planRequest.PID, ProcessName: planRequest.ProcessName,
		ExpectedScriptSHA: planRequest.ExpectedSHA256, TimeoutSeconds: planRequest.TimeoutSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	if execution.Job.State != job.StateUncertain || execution.Receipt.State != "uncertain" ||
		execution.Receipt.Failure == "" || execution.Receipt.OutputSHA256 != execution.OutputSHA256 {
		t.Fatalf("failed execution must become uncertain with a durable receipt: %+v", execution)
	}
	receiptStatus, err := manager.ReadScriptReceipt(jobs, planned.Job.ID, planRequest.OperationID)
	if err != nil || receiptStatus.Receipt == nil || receiptStatus.Receipt.State != "uncertain" ||
		receiptStatus.Reconciliation != "manual_review" {
		t.Fatalf("uncertain receipt status=%+v err=%v", receiptStatus, err)
	}
	receiptBody, err := os.ReadFile(manager.scriptReceiptPath(planRequest.OperationID))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(receiptBody), planRequest.DeviceID) || strings.Contains(string(receiptBody), planRequest.ProcessName) {
		t.Fatal("uncertain receipt diagnostics must redact raw device and process identifiers")
	}
	if !strings.Contains(receiptStatus.Receipt.Failure, "[device]") || !strings.Contains(receiptStatus.Receipt.Failure, "[process]") {
		t.Fatalf("receipt diagnostic was not redacted: %q", receiptStatus.Receipt.Failure)
	}
	if _, err := manager.ExecuteScript(context.Background(), jobs, ScriptExecuteRequest{
		JobID: planned.Job.ID, OperationID: planRequest.OperationID, DeviceID: planRequest.DeviceID,
		PID: planRequest.PID, ProcessName: planRequest.ProcessName,
		ExpectedScriptSHA: planRequest.ExpectedSHA256, TimeoutSeconds: planRequest.TimeoutSeconds,
	}); err == nil {
		t.Fatal("uncertain script job must not replay")
	}
	fridaCalls := 0
	for _, call := range *calls {
		if strings.Contains(call, "from frida_tools.repl import main; main()") {
			fridaCalls++
		}
	}
	if fridaCalls != 1 {
		t.Fatalf("uncertain script was replayed: calls=%v", *calls)
	}
}

func TestFridaScriptRejectsSourceOutsideDeviceScriptsDirectory(t *testing.T) {
	manager, jobs, request, _ := newScriptTestHarness(t, "usb", "lab_only", false)
	outside := filepath.Join(t.TempDir(), "outside.js")
	if err := os.WriteFile(outside, []byte("send('outside');"), 0o600); err != nil {
		t.Fatal(err)
	}
	request.ScriptPath = outside
	request.ExpectedSHA256 = hashBytes([]byte("send('outside');"))
	if _, err := manager.PlanScript(context.Background(), jobs, request); err == nil ||
		!strings.Contains(err.Error(), "inside this device workspace scripts directory") {
		t.Fatalf("outside script path accepted: %v", err)
	}
}

func TestFridaScriptPrepareRevalidatesExactProcessIdentity(t *testing.T) {
	manager, jobs, planRequest, _ := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, planRequest)
	if err != nil {
		t.Fatal(err)
	}
	manager.run = func(_ context.Context, executable string, args []string, _, _ int, _ string) toolprocess.Result {
		switch {
		case executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.lsd import main; main()":
			return toolprocess.Result{Stdout: []byte("Id              Type    Name          OS\nusb:device-1    usb     Test Phone    Android 15\n"), ExitCode: 0}
		case executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.ps import main; main()":
			return toolprocess.Result{Stdout: []byte("[{\"pid\":1234,\"name\":\"different.process\"}]"), ExitCode: 0}
		default:
			return toolprocess.Result{ExitCode: 1, Err: errors.New("unexpected execution")}
		}
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, planRequest.OperationID,
		planRequest.DeviceID, planRequest.PID, planRequest.ProcessName); err == nil ||
		!strings.Contains(err.Error(), "identity changed or is absent") {
		t.Fatalf("stale process identity was approved: %v", err)
	}
}

func TestFridaScriptReconcileMissingReceiptAsUncertainWithoutReplay(t *testing.T) {
	manager, jobs, request, calls := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, request.OperationID,
		request.DeviceID, request.PID, request.ProcessName); err != nil {
		t.Fatal(err)
	}
	running, err := jobs.Transition(job.TransitionRequest{
		JobID: planned.Job.ID, OperationID: request.OperationID, To: job.StateRunning,
	})
	if err != nil || running.State != job.StateRunning {
		t.Fatalf("running=%+v err=%v", running, err)
	}
	before, err := manager.ReadScriptReceipt(jobs, planned.Job.ID, request.OperationID)
	if err != nil || before.ReceiptFound || before.Reconciliation != "check_running_lock" {
		t.Fatalf("missing receipt status=%+v err=%v", before, err)
	}
	after, err := manager.ReconcileScript(context.Background(), jobs, planned.Job.ID, request.OperationID)
	if err != nil || after.Job.State != job.StateUncertain || after.ReceiptFound {
		t.Fatalf("reconciled status=%+v err=%v", after, err)
	}
	if _, err := manager.ReconcileScript(context.Background(), jobs, planned.Job.ID, request.OperationID); err != nil {
		t.Fatalf("reconciliation retry must be idempotent: %v", err)
	}
	for _, call := range *calls {
		if strings.Contains(call, "from frida_tools.repl import main; main()") {
			t.Fatalf("reconciliation must never execute a script: %v", *calls)
		}
	}
}

func TestFridaScriptReconcileDoesNotRaceLiveDeviceLock(t *testing.T) {
	manager, jobs, request, _ := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, request.OperationID,
		request.DeviceID, request.PID, request.ProcessName); err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.Transition(job.TransitionRequest{
		JobID: planned.Job.ID, OperationID: request.OperationID, To: job.StateRunning,
	}); err != nil {
		t.Fatal(err)
	}
	release, err := recordio.Acquire(fridaDeviceLockPath(manager.root, request.DeviceID), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	inFlight, reconcileErr := manager.ReconcileScript(context.Background(), jobs, planned.Job.ID, request.OperationID)
	releaseErr := release()
	if reconcileErr != nil || releaseErr != nil || inFlight.Reconciliation != "in_flight" ||
		inFlight.Job.State != job.StateRunning {
		t.Fatalf("live device operation was reconciled: status=%+v reconcileErr=%v releaseErr=%v",
			inFlight, reconcileErr, releaseErr)
	}
	afterRelease, err := manager.ReconcileScript(context.Background(), jobs, planned.Job.ID, request.OperationID)
	if err != nil || afterRelease.Job.State != job.StateUncertain {
		t.Fatalf("interrupted operation did not reconcile after lock release: status=%+v err=%v", afterRelease, err)
	}
}

func TestFridaScriptReconcileStartedOnlyReceiptAsUncertain(t *testing.T) {
	manager, jobs, request, _ := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, request.OperationID,
		request.DeviceID, request.PID, request.ProcessName); err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.Transition(job.TransitionRequest{
		JobID: planned.Job.ID, OperationID: request.OperationID, To: job.StateRunning,
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	receipt := ScriptReceipt{
		SchemaVersion: scriptReceiptSchema, JobID: planned.Job.ID, OperationID: request.OperationID,
		EngagementID: planned.Job.EngagementID, Target: planned.Job.Target,
		DeviceSHA256: hashString(request.DeviceID), PID: request.PID,
		ProcessNameSHA256: hashString(request.ProcessName), ScriptSHA256: request.ExpectedSHA256,
		ToolIdentity: planned.Job.ToolIdentity, InputRevision: planned.Job.InputRevision,
		TimeoutSeconds: request.TimeoutSeconds, State: "started", StartedUTC: now,
	}
	if err := manager.writeScriptReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	status, err := manager.ReadScriptReceipt(jobs, planned.Job.ID, request.OperationID)
	if err != nil || status.Reconciliation != "check_running_lock" {
		t.Fatalf("started receipt status=%+v err=%v", status, err)
	}
	reconciled, err := manager.ReconcileScript(context.Background(), jobs, planned.Job.ID, request.OperationID)
	if err != nil || reconciled.Job.State != job.StateUncertain {
		t.Fatalf("started-only receipt reconciliation=%+v err=%v", reconciled, err)
	}
}

func TestFridaScriptReconcileAppliedReceiptAfterInterruptedJobTransition(t *testing.T) {
	manager, jobs, request, _ := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, request.OperationID,
		request.DeviceID, request.PID, request.ProcessName); err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.Transition(job.TransitionRequest{
		JobID: planned.Job.ID, OperationID: request.OperationID, To: job.StateRunning,
	}); err != nil {
		t.Fatal(err)
	}
	exitCode := 0
	outputHash := hashBytes([]byte("script complete"))
	now := time.Now().UTC().Format(time.RFC3339Nano)
	receipt := ScriptReceipt{
		SchemaVersion: scriptReceiptSchema, JobID: planned.Job.ID, OperationID: request.OperationID,
		EngagementID: planned.Job.EngagementID, Target: planned.Job.Target,
		DeviceSHA256: hashString(request.DeviceID), PID: request.PID,
		ProcessNameSHA256: hashString(request.ProcessName), ScriptSHA256: request.ExpectedSHA256,
		ToolIdentity: planned.Job.ToolIdentity, InputRevision: planned.Job.InputRevision,
		TimeoutSeconds: request.TimeoutSeconds, State: "applied", StartedUTC: now, CompletedUTC: now,
		ExitCode: &exitCode, OutputSHA256: outputHash,
		CleanupState: "frida-cli-exited; script not eternalized; target process not killed",
	}
	if err := manager.writeScriptReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	before, err := manager.ReadScriptReceipt(jobs, planned.Job.ID, request.OperationID)
	if err != nil || before.Reconciliation != "check_running_lock" || before.Receipt == nil {
		t.Fatalf("applied receipt status=%+v err=%v", before, err)
	}
	after, err := manager.ReconcileScript(context.Background(), jobs, planned.Job.ID, request.OperationID)
	if err != nil || after.Job.State != job.StateApplied || after.Job.ResultIdentity != outputHash {
		t.Fatalf("applied receipt reconciliation=%+v err=%v", after, err)
	}
}

func TestFridaScriptReceiptRejectsTamperedTargetIdentity(t *testing.T) {
	manager, jobs, request, _ := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, request.OperationID,
		request.DeviceID, request.PID, request.ProcessName); err != nil {
		t.Fatal(err)
	}
	exitCode := 0
	now := time.Now().UTC().Format(time.RFC3339Nano)
	receipt := ScriptReceipt{
		SchemaVersion: scriptReceiptSchema, JobID: planned.Job.ID, OperationID: request.OperationID,
		EngagementID: planned.Job.EngagementID, Target: "frida-process:tampered",
		DeviceSHA256: hashString(request.DeviceID), PID: request.PID,
		ProcessNameSHA256: hashString(request.ProcessName), ScriptSHA256: request.ExpectedSHA256,
		ToolIdentity: planned.Job.ToolIdentity, InputRevision: planned.Job.InputRevision,
		TimeoutSeconds: request.TimeoutSeconds, State: "applied", StartedUTC: now, CompletedUTC: now,
		ExitCode: &exitCode, OutputSHA256: hashBytes([]byte("output")),
	}
	if err := manager.writeScriptReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ReadScriptReceipt(jobs, planned.Job.ID, request.OperationID); err == nil ||
		!strings.Contains(err.Error(), "does not match the durable job") {
		t.Fatalf("tampered receipt accepted: %v", err)
	}
}

func TestFridaScriptStagedHashMismatchDoesNotStartJob(t *testing.T) {
	manager, jobs, request, calls := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, request.OperationID,
		request.DeviceID, request.PID, request.ProcessName); err != nil {
		t.Fatal(err)
	}
	workspace, err := androidinspect.PrepareWorkspace(manager.root, request.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedScriptPath(workspace, request.OperationID), []byte("send('tampered');"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = manager.ExecuteScript(context.Background(), jobs, ScriptExecuteRequest{
		JobID: planned.Job.ID, OperationID: request.OperationID, DeviceID: request.DeviceID,
		PID: request.PID, ProcessName: request.ProcessName,
		ExpectedScriptSHA: request.ExpectedSHA256, TimeoutSeconds: request.TimeoutSeconds,
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("tampered staged script accepted: %v", err)
	}
	current, getErr := jobs.Get(planned.Job.ID)
	if getErr != nil || current.State != job.StatePrepared {
		t.Fatalf("tampered script should not start Job: %+v err=%v", current, getErr)
	}
	for _, call := range *calls {
		if strings.Contains(call, "from frida_tools.repl import main; main()") {
			t.Fatalf("tampered script was executed: %v", *calls)
		}
	}
}

func TestFridaScriptRejectsChangedDeviceOrProcessBeforeRunning(t *testing.T) {
	manager, jobs, request, calls := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, request.OperationID,
		request.DeviceID, request.PID, request.ProcessName); err != nil {
		t.Fatal(err)
	}
	manager.run = func(_ context.Context, executable string, args []string, _, _ int, _ string) toolprocess.Result {
		if executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.lsd import main; main()" {
			return toolprocess.Result{Stdout: []byte("Id Type Name OS\n"), ExitCode: 0}
		}
		return toolprocess.Result{ExitCode: 1, Err: errors.New("unexpected process query")}
	}
	_, err = manager.ExecuteScript(context.Background(), jobs, ScriptExecuteRequest{
		JobID: planned.Job.ID, OperationID: request.OperationID, DeviceID: request.DeviceID,
		PID: request.PID, ProcessName: request.ProcessName,
		ExpectedScriptSHA: request.ExpectedSHA256, TimeoutSeconds: request.TimeoutSeconds,
	})
	if err == nil || !strings.Contains(err.Error(), "not present in the current device list") {
		t.Fatalf("disconnected device was accepted: %v", err)
	}
	current, getErr := jobs.Get(planned.Job.ID)
	if getErr != nil || current.State != job.StatePrepared {
		t.Fatalf("disconnected device should not start Job: %+v err=%v", current, getErr)
	}
	for _, call := range *calls {
		if strings.Contains(call, "from frida_tools.repl import main; main()") {
			t.Fatalf("disconnected device script was executed: %v", *calls)
		}
	}
}

func TestFridaScriptTruncatedOutputBecomesUncertainWithReceipt(t *testing.T) {
	manager, jobs, request, _ := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, request.OperationID,
		request.DeviceID, request.PID, request.ProcessName); err != nil {
		t.Fatal(err)
	}
	manager.run = func(_ context.Context, executable string, args []string, _, _ int, _ string) toolprocess.Result {
		if executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.lsd import main; main()" {
			return toolprocess.Result{Stdout: []byte("Id              Type    Name          OS\nusb:device-1    usb     Test Phone    Android 15\n"), ExitCode: 0}
		}
		if executable == "python.exe" && len(args) >= 2 && args[1] == "from frida_tools.ps import main; main()" {
			return toolprocess.Result{Stdout: []byte("[{\"pid\":1234,\"name\":\"com.example.app\"}]"), ExitCode: 0}
		}
		return toolprocess.Result{Stdout: []byte("partial"), ExitCode: 0, Truncated: true}
	}
	execution, err := manager.ExecuteScript(context.Background(), jobs, ScriptExecuteRequest{
		JobID: planned.Job.ID, OperationID: request.OperationID, DeviceID: request.DeviceID,
		PID: request.PID, ProcessName: request.ProcessName,
		ExpectedScriptSHA: request.ExpectedSHA256, TimeoutSeconds: request.TimeoutSeconds,
	})
	if err != nil || execution.Job.State != job.StateUncertain || execution.Receipt.State != "uncertain" ||
		!execution.Receipt.OutputTruncated || execution.Receipt.Failure == "" {
		t.Fatalf("truncated execution=%+v err=%v", execution, err)
	}
}

func TestFridaScriptStartedReceiptPersistenceFailureDoesNotLaunchCLI(t *testing.T) {
	manager, jobs, request, calls := newScriptTestHarness(t, "usb", "lab_only", false)
	planned, err := manager.PlanScript(context.Background(), jobs, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.PrepareScript(context.Background(), jobs, planned.Job.ID, request.OperationID,
		request.DeviceID, request.PID, request.ProcessName); err != nil {
		t.Fatal(err)
	}
	receiptDir := filepath.Join(manager.root, "state", "frida", "receipts")
	if err := os.MkdirAll(filepath.Dir(receiptDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(receiptDir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = manager.ExecuteScript(context.Background(), jobs, ScriptExecuteRequest{
		JobID: planned.Job.ID, OperationID: request.OperationID, DeviceID: request.DeviceID,
		PID: request.PID, ProcessName: request.ProcessName,
		ExpectedScriptSHA: request.ExpectedSHA256, TimeoutSeconds: request.TimeoutSeconds,
	})
	if err == nil || !strings.Contains(err.Error(), "was not launched") {
		t.Fatalf("receipt persistence failure was not surfaced: %v", err)
	}
	current, getErr := jobs.Get(planned.Job.ID)
	if getErr != nil || current.State != job.StateFailed {
		t.Fatalf("receipt failure should close Job as failed before launch: %+v err=%v", current, getErr)
	}
	for _, call := range *calls {
		if strings.Contains(call, "from frida_tools.repl import main; main()") {
			t.Fatalf("Frida CLI launched without a started receipt: %v", *calls)
		}
	}
}
