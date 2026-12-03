package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"reverseresearch/internal/casebook"
	researchcore "reverseresearch/internal/core"
	"reverseresearch/internal/engagement"
	"reverseresearch/internal/fridainspect"
	"reverseresearch/internal/job"
)

func main() {
	rootFlag := flag.String("root", ".", "ReverseResearch project root")
	hostFlag := flag.String("host", "127.0.0.1", "Frida remote host")
	portFlag := flag.Int("port", 16416, "Frida remote port")
	pidFlag := flag.Uint("pid", 1074, "existing target PID")
	processFlag := flag.String("process", "app.lawnchair", "exact existing process name")
	timeoutFlag := flag.Int("timeout-seconds", 5, "Frida script timeout (1-30 seconds)")
	flag.Parse()
	if *pidFlag == 0 || *pidFlag > uint(^uint32(0)) {
		fail(fmt.Errorf("pid must fit a non-zero uint32"))
	}
	if *portFlag < 1 || *portFlag > 65535 || *timeoutFlag < 1 || *timeoutFlag > 30 {
		fail(fmt.Errorf("port must be 1-65535 and timeout-seconds must be 1-30"))
	}
	root, err := filepath.Abs(*rootFlag)
	if err != nil {
		fail(err)
	}
	deviceID := fmt.Sprintf("%s:%d", *hostFlag, *portFlag)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	service, err := researchcore.New(root)
	if err != nil {
		fail(err)
	}
	index, err := service.ScanTools()
	if err != nil {
		fail(err)
	}
	fridaTool, ok := index.ByName("frida")
	if !ok || !fridaTool.Available || fridaTool.Version != "16.7.19" || fridaTool.HealthStatus != "runtime-profile-present" {
		fail(fmt.Errorf("expected verified Frida 16.7.19 runtime; available=%t version=%q health=%q",
			ok && fridaTool.Available, fridaTool.Version, fridaTool.HealthStatus))
	}
	adbTool, ok := index.ByName("adb")
	if !ok || !adbTool.Available {
		fail(fmt.Errorf("project ADB runtime is unavailable"))
	}
	connectOutput, err := exec.CommandContext(ctx, adbTool.Path, "connect", deviceID).CombinedOutput()
	if err != nil || strings.Contains(strings.ToLower(string(connectOutput)), "failed to connect") {
		fail(fmt.Errorf("ADB connect failed: %s (%v)", strings.TrimSpace(string(connectOutput)), err))
	}
	deviceList, err := exec.CommandContext(ctx, adbTool.Path, "devices", "-l").CombinedOutput()
	if err != nil || !strings.Contains(string(deviceList), deviceID) {
		fail(fmt.Errorf("ADB device is not connected after connect: %s (%v)", strings.TrimSpace(string(deviceList)), err))
	}
	devices, err := service.FridaDevices(ctx)
	if err != nil {
		fail(fmt.Errorf("enumerate Frida devices: %w", err))
	}
	deviceFound := false
	for _, item := range devices {
		if item.ID == deviceID {
			deviceFound = true
			break
		}
	}
	if !deviceFound {
		fail(fmt.Errorf("Frida device %q is absent from fresh enumeration", deviceID))
	}
	processes, err := service.FridaProcesses(ctx, deviceID)
	if err != nil {
		fail(fmt.Errorf("enumerate Frida processes: %w", err))
	}
	var target fridainspect.Process
	for _, item := range processes {
		if item.PID == uint32(*pidFlag) && item.Name == *processFlag {
			target = item
			break
		}
	}
	if target.TargetRef == "" {
		fail(fmt.Errorf("exact target %s PID %d is absent from fresh process enumeration", *processFlag, *pidFlag))
	}

	workspace, err := service.PrepareFridaWorkspace(deviceID)
	if err != nil {
		fail(fmt.Errorf("prepare device workspace: %w", err))
	}
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	scriptPath := filepath.Join(workspace.ScriptsPath, "rr-live-"+stamp+".js")
	const marker = "RR_FRIDA_CORE_E2E"
	scriptBody := []byte("send('" + marker + "');\n")
	if err := os.WriteFile(scriptPath, scriptBody, 0o600); err != nil {
		fail(fmt.Errorf("write smoke script: %w", err))
	}
	scriptDigest := sha256.Sum256(scriptBody)
	scriptSHA := hex.EncodeToString(scriptDigest[:])
	operationID := "rr-frida-live-" + stamp
	recoveryOperationID := operationID + "-reconcile"

	eng, err := service.CreateEngagement(engagement.CreateRequest{
		Organization: "ReverseResearch local emulator lab",
		Operator:     "local operator",
		Scope: engagement.Scope{
			Targets:        []string{target.TargetRef},
			AllowedActions: []string{"frida_script_execute"},
			Authorization: engagement.Authorization{
				Status: "granted",
				Basis:  "User-requested Frida Attach verification on the local MuMu emulator",
			},
			NetworkProfile: engagement.NetworkProfile{
				Mode:  "lab_only",
				Notes: "Local emulator only; script calls send() and does not issue network requests or change target state",
			},
			Stealth:      "low",
			Deliverables: []string{"Frida Attach verification", "durable execution receipt"},
			Cleanup:      []string{"leave target process running", "do not eternalize or kill target"},
		},
	})
	if err != nil {
		fail(fmt.Errorf("create scoped engagement: %w", err))
	}
	caseRecord, err := service.CreateCase(casebook.CreateRequest{
		Title:        "MuMu Android 15 Frida Core end-to-end verification",
		Route:        "android",
		EngagementID: eng.ID,
		Targets: []casebook.Target{{
			ID: "mumu-process", Kind: "android-process", Identity: target.TargetRef,
			Label: "MuMu Android 15 x86_64 / " + *processFlag,
		}},
	})
	if err != nil {
		fail(fmt.Errorf("create Case: %w", err))
	}
	planRequest := fridainspect.ScriptPlanRequest{
		OperationID: operationID, EngagementID: eng.ID, DeviceID: deviceID,
		PID: uint32(*pidFlag), ProcessName: *processFlag, ScriptPath: scriptPath,
		ExpectedSHA256: scriptSHA, TimeoutSeconds: *timeoutFlag,
	}
	planned, err := service.PlanFridaScript(ctx, planRequest)
	if err != nil {
		fail(fmt.Errorf("Frida Plan: %w", err))
	}
	prepared, err := service.PrepareFridaScript(ctx, planned.Job.ID, operationID, deviceID, uint32(*pidFlag), *processFlag)
	if err != nil || prepared.State != job.StatePrepared {
		fail(fmt.Errorf("Frida Prepare failed: state=%q err=%v", prepared.State, err))
	}
	execution, executionErr := service.ExecuteFridaScript(ctx, fridainspect.ScriptExecuteRequest{
		JobID: planned.Job.ID, OperationID: operationID, DeviceID: deviceID,
		PID: uint32(*pidFlag), ProcessName: *processFlag,
		ExpectedScriptSHA: scriptSHA, TimeoutSeconds: *timeoutFlag,
	})
	receiptStatus, receiptErr := service.FridaScriptReceipt(planned.Job.ID, operationID)
	if receiptErr != nil {
		fail(fmt.Errorf("read live receipt: %w", receiptErr))
	}
	if executionErr != nil {
		_, _ = service.AddCaseEvidence(caseRecord.ID, casebook.EvidenceRequest{
			Summary: "Frida live execution did not complete successfully",
			Kind:    "runtime-execution", SourcePath: scriptPath,
			Confidence: "unverified", Authority: "controlled-run", Coverage: "partial",
			Limitations: []string{"Live Attach did not reach an applied result", "Automatic replay is forbidden"},
			Location:    fmt.Sprintf("%s PID %d", *processFlag, *pidFlag),
			Notes:       executionErr.Error(), RawExcerpt: execution.Stdout + "\n" + execution.Stderr,
			ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		})
		fail(fmt.Errorf("Frida Execute ended in state %q: %w", execution.Job.State, executionErr))
	}
	if execution.Job.State != job.StateApplied || execution.ExitCode != 0 || !strings.Contains(execution.Stdout, marker) {
		fail(fmt.Errorf("Frida Execute did not return the expected marker: state=%q exit=%d", execution.Job.State, execution.ExitCode))
	}
	if !receiptStatus.ReceiptFound || receiptStatus.Receipt == nil || receiptStatus.Receipt.State != "applied" {
		fail(fmt.Errorf("live execution has no matching durable applied receipt"))
	}
	reconciled, err := service.ReconcileFridaScript(ctx, planned.Job.ID, operationID)
	if err != nil || reconciled.Job.State != job.StateApplied || reconciled.Receipt == nil || reconciled.Receipt.State != "applied" {
		fail(fmt.Errorf("applied receipt reconciliation failed: state=%q err=%v", reconciled.Job.State, err))
	}

	liveEvidence, err := service.AddCaseEvidence(caseRecord.ID, casebook.EvidenceRequest{
		Summary: "Frida 16.7.19 Host/Server attached to the existing MuMu Android 15 process and returned send()",
		Kind:    "runtime-execution", SourcePath: scriptPath,
		Confidence: "observed", Authority: "controlled-run", Coverage: "partial",
		Limitations: []string{"Only MuMu Android 15 x86_64 was tested", "Only the selected existing process was attached",
			"The smoke script sends a marker and does not exercise application business logic"},
		Location: fmt.Sprintf("%s PID %d", *processFlag, *pidFlag),
		Notes:    "Core path: Plan -> Prepare -> Execute -> Receipt -> Reconcile. Target was not spawned, eternalized or killed.",
		ReproCommand: "go run ./tools/smoke/frida-live --host " + *hostFlag + " --port " + fmt.Sprint(*portFlag) +
			" --pid " + fmt.Sprint(*pidFlag) + " --process " + *processFlag,
		RawExcerpt: execution.Stdout, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		fail(fmt.Errorf("record live evidence: %w", err))
	}
	liveFinding, err := service.AddCaseFinding(caseRecord.ID, casebook.FindingRequest{
		Title:      "MuMu Android 15 Frida 16.7.19 Attach verified through Core",
		Conclusion: "The existing process accepted a Frida JavaScript script and returned the expected send() marker; a durable applied receipt was read and reconciled.",
		Strength:   "observed", Confidence: "high", Severity: "info", Category: "android-runtime", Status: "validated",
		AffectedAsset: target.TargetRef, Reproducibility: "reproduced", EvidenceIDs: []string{liveEvidence.ID},
	})
	if err != nil {
		fail(fmt.Errorf("record live Finding: %w", err))
	}
	liveHypothesis, err := service.AddCaseHypothesis(caseRecord.ID, casebook.HypothesisRequest{
		Hypothesis:            "Frida 16.7.19 can attach to the authorized MuMu Android 15 x86_64 process through the RR Core path.",
		SupportingEvidenceIDs: []string{liveEvidence.ID},
		RequiredExperiment:    "Repeat the bounded attach on a second clean MuMu Android 15 clone.",
	})
	if err != nil {
		fail(fmt.Errorf("add live hypothesis: %w", err))
	}
	liveHypothesis, err = service.UpdateCaseHypothesis(caseRecord.ID, liveHypothesis.ID, casebook.HypothesisUpdateRequest{
		Status: casebook.HypothesisSupported, SupportingEvidenceIDs: []string{liveEvidence.ID},
		RequiredExperiment: "Repeat the bounded attach on a second clean MuMu Android 15 clone.",
	})
	if err != nil {
		fail(fmt.Errorf("support live hypothesis: %w", err))
	}

	// Simulate a crash after Job enters running but before the started receipt is written.
	recoveryPlan, err := service.PlanFridaScript(ctx, fridainspect.ScriptPlanRequest{
		OperationID: recoveryOperationID, EngagementID: eng.ID, DeviceID: deviceID,
		PID: uint32(*pidFlag), ProcessName: *processFlag, ScriptPath: scriptPath,
		ExpectedSHA256: scriptSHA, TimeoutSeconds: *timeoutFlag,
	})
	if err != nil {
		fail(fmt.Errorf("plan recovery injection: %w", err))
	}
	if _, err := service.PrepareFridaScript(ctx, recoveryPlan.Job.ID, recoveryOperationID, deviceID, uint32(*pidFlag), *processFlag); err != nil {
		fail(fmt.Errorf("prepare recovery injection: %w", err))
	}
	if _, err := service.TransitionJob(job.TransitionRequest{
		JobID: recoveryPlan.Job.ID, OperationID: recoveryOperationID, To: job.StateRunning,
	}); err != nil {
		fail(fmt.Errorf("inject interrupted running state: %w", err))
	}
	recovery, err := service.ReconcileFridaScript(ctx, recoveryPlan.Job.ID, recoveryOperationID)
	if err != nil || recovery.Job.State != job.StateUncertain || recovery.ReceiptFound || recovery.Reconciliation != "manual_review" {
		fail(fmt.Errorf("interrupted operation did not fail closed: state=%q receipt=%t disposition=%q err=%v",
			recovery.Job.State, recovery.ReceiptFound, recovery.Reconciliation, err))
	}
	_, replayErr := service.ExecuteFridaScript(ctx, fridainspect.ScriptExecuteRequest{
		JobID: recoveryPlan.Job.ID, OperationID: recoveryOperationID, DeviceID: deviceID,
		PID: uint32(*pidFlag), ProcessName: *processFlag,
		ExpectedScriptSHA: scriptSHA, TimeoutSeconds: *timeoutFlag,
	})
	if replayErr == nil {
		fail(fmt.Errorf("uncertain operation unexpectedly accepted replay"))
	}
	recoveryAfterReplay, err := service.GetJob(recoveryPlan.Job.ID)
	if err != nil || recoveryAfterReplay.State != job.StateUncertain {
		fail(fmt.Errorf("replay rejection changed recovery state: state=%q err=%v", recoveryAfterReplay.State, err))
	}
	recoveryEvidence, err := service.AddCaseEvidence(caseRecord.ID, casebook.EvidenceRequest{
		Summary: "Interrupted Frida Job without receipt reconciled to uncertain and replay was rejected",
		Kind:    "fault-injection", Confidence: "observed", Authority: "controlled-run", Coverage: "partial",
		Limitations: []string{"Deterministic injection at running-before-started-receipt crash window",
			"No second Frida Attach was performed", "Uncertain still requires human review"},
		Location:   fmt.Sprintf("%s PID %d / Job %s", *processFlag, *pidFlag, recoveryPlan.Job.ID),
		Notes:      "Reconcile changed the running Job to uncertain/manual_review; Execute rejected reuse of the same operation_id.",
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		fail(fmt.Errorf("record recovery evidence: %w", err))
	}
	recoveryFinding, err := service.AddCaseFinding(caseRecord.ID, casebook.FindingRequest{
		Title:      "Frida uncertain recovery prevents automatic replay",
		Conclusion: "A running Frida Job without a receipt reconciles to uncertain/manual_review; the same operation_id cannot execute again.",
		Strength:   "observed", Confidence: "high", Severity: "info", Category: "execution-recovery", Status: "validated",
		AffectedAsset: target.TargetRef, Reproducibility: "reproduced", EvidenceIDs: []string{recoveryEvidence.ID},
	})
	if err != nil {
		fail(fmt.Errorf("record recovery Finding: %w", err))
	}
	recoveryHypothesis, err := service.AddCaseHypothesis(caseRecord.ID, casebook.HypothesisRequest{
		Hypothesis:            "An interrupted Frida Job without a receipt reconciles to uncertain and cannot be replayed automatically.",
		SupportingEvidenceIDs: []string{recoveryEvidence.ID},
		RequiredExperiment:    "Repeat with a started-only receipt and verify manual_review remains fail-closed.",
	})
	if err != nil {
		fail(fmt.Errorf("add recovery hypothesis: %w", err))
	}
	recoveryHypothesis, err = service.UpdateCaseHypothesis(caseRecord.ID, recoveryHypothesis.ID, casebook.HypothesisUpdateRequest{
		Status: casebook.HypothesisSupported, SupportingEvidenceIDs: []string{recoveryEvidence.ID},
		RequiredExperiment: "Repeat with a started-only receipt and verify manual_review remains fail-closed.",
	})
	if err != nil {
		fail(fmt.Errorf("support recovery hypothesis: %w", err))
	}

	verification, err := service.VerifyCase(caseRecord.ID)
	if err != nil || !verification.Valid {
		body, _ := json.MarshalIndent(verification, "", "  ")
		fail(fmt.Errorf("Case verification failed: %s err=%v", string(body), err))
	}
	result := map[string]any{
		"root": root, "frida_version": fridaTool.Version, "device_id": deviceID,
		"pid": uint32(*pidFlag), "process_name": *processFlag,
		"case_id": caseRecord.ID, "engagement_id": eng.ID, "script_sha256": scriptSHA,
		"live_job_id": planned.Job.ID, "live_operation_id": operationID,
		"live_state": execution.Job.State, "live_exit_code": execution.ExitCode,
		"live_output_sha256": execution.OutputSHA256, "live_marker_observed": strings.Contains(execution.Stdout, marker),
		"receipt_found": receiptStatus.ReceiptFound, "receipt_state": receiptStatus.Receipt.State,
		"reconciled_state": reconciled.Job.State, "reconciled_receipt_found": reconciled.Receipt != nil,
		"recovery_job_id": recoveryPlan.Job.ID, "recovery_state": recovery.Job.State,
		"recovery_receipt_found": recovery.ReceiptFound, "recovery_disposition": recovery.Reconciliation,
		"replay_rejected": replayErr != nil, "case_verified": verification.Valid,
		"evidence_ids":   []string{liveEvidence.ID, recoveryEvidence.ID},
		"finding_ids":    []string{liveFinding.ID, recoveryFinding.ID},
		"hypothesis_ids": []string{liveHypothesis.ID, recoveryHypothesis.ID},
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
