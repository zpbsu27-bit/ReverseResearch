package server

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"reverseresearch/internal/fridainspect"
)

func (r *Runtime) addFridaScriptTools() {
	openWorld := true
	additive := false
	r.addTool(&mcp.Tool{
		Name:        "frida_workspace_prepare",
		Description: "Create an isolated per-device Frida workspace and scripts directory using a hashed device identifier. This is local filesystem setup only; it does not connect to or query the device.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &additive, IdempotentHint: true, OpenWorldHint: &openWorld},
		InputSchema: objectSchema(map[string]any{
			"device_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 512},
		}, "device_id"),
	}, func(_ context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct {
			DeviceID string `json:"device_id"`
		}
		if err := decodeArguments(request, &args); err != nil {
			return nil, err
		}
		result, err := r.core.PrepareFridaWorkspace(args.DeviceID)
		if err != nil {
			return nil, err
		}
		return structuredResult(result)
	})

	r.addTool(&mcp.Tool{
		Name:        "frida_script_plan",
		Description: "Stage and plan one Frida JavaScript file for an exact device/PID/process identity. script_path must be inside the scripts_path returned by frida_workspace_prepare and its SHA-256 must match. Creates a job only; it does not attach or execute the script. The returned engagement_target must be authorized for frida_script_execute with an active network interaction scope; offline engagements cannot prepare scripts.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &additive, IdempotentHint: true, OpenWorldHint: &openWorld},
		InputSchema: objectSchema(map[string]any{
			"operation_id":    map[string]any{"type": "string", "minLength": 1, "maxLength": 160},
			"engagement_id":   map[string]any{"type": "string", "minLength": 1},
			"device_id":       map[string]any{"type": "string", "minLength": 1, "maxLength": 512},
			"pid":             map[string]any{"type": "integer", "minimum": 1, "maximum": 4294967295},
			"process_name":    map[string]any{"type": "string", "minLength": 1, "maxLength": 512},
			"script_path":     map[string]any{"type": "string", "minLength": 1},
			"expected_sha256": map[string]any{"type": "string", "pattern": "^[A-Fa-f0-9]{64}$"},
			"timeout_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 30},
		}, "operation_id", "engagement_id", "device_id", "pid", "process_name", "script_path", "expected_sha256", "timeout_seconds"),
	}, func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args fridainspect.ScriptPlanRequest
		if err := decodeArguments(request, &args); err != nil {
			return nil, err
		}
		result, err := r.core.PlanFridaScript(ctx, args)
		if err != nil {
			return nil, err
		}
		return structuredResult(result)
	})

	r.addTool(&mcp.Tool{
		Name:        "frida_script_prepare",
		Description: "Revalidate that the exact Frida device/PID/process is still present, then prepare the planned job only if the engagement grants frida_script_execute for its exact engagement_target and permits active network interaction. This is the explicit approval gate; it does not execute the script.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &additive, IdempotentHint: true, OpenWorldHint: &openWorld},
		InputSchema: objectSchema(map[string]any{
			"job_id":       map[string]any{"type": "string", "minLength": 1},
			"operation_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 160},
			"device_id":    map[string]any{"type": "string", "minLength": 1, "maxLength": 512},
			"pid":          map[string]any{"type": "integer", "minimum": 1, "maximum": 4294967295},
			"process_name": map[string]any{"type": "string", "minLength": 1, "maxLength": 512},
		}, "job_id", "operation_id", "device_id", "pid", "process_name"),
	}, func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct {
			JobID       string `json:"job_id"`
			OperationID string `json:"operation_id"`
			DeviceID    string `json:"device_id"`
			PID         uint32 `json:"pid"`
			ProcessName string `json:"process_name"`
		}
		if err := decodeArguments(request, &args); err != nil {
			return nil, err
		}
		result, err := r.core.PrepareFridaScript(ctx, args.JobID, args.OperationID, args.DeviceID, args.PID, args.ProcessName)
		if err != nil {
			return nil, err
		}
		return structuredResult(result)
	})

	destructive := true
	r.addTool(&mcp.Tool{
		Name:        "frida_script_execute",
		Description: "Execute a previously prepared Frida script job against the exact authorized PID. Attach-only; no spawn, eternalize or target kill. The staged script SHA-256, device/PID/process identity and 1..30 second timeout must match the job. Once execution starts, failures/timeouts become uncertain and are never replayed; manual reconciliation is required.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &destructive, IdempotentHint: false, OpenWorldHint: &openWorld},
		InputSchema: objectSchema(map[string]any{
			"job_id":                 map[string]any{"type": "string", "minLength": 1},
			"operation_id":           map[string]any{"type": "string", "minLength": 1, "maxLength": 160},
			"device_id":              map[string]any{"type": "string", "minLength": 1, "maxLength": 512},
			"pid":                    map[string]any{"type": "integer", "minimum": 1, "maximum": 4294967295},
			"process_name":           map[string]any{"type": "string", "minLength": 1, "maxLength": 512},
			"expected_script_sha256": map[string]any{"type": "string", "pattern": "^[A-Fa-f0-9]{64}$"},
			"timeout_seconds":        map[string]any{"type": "integer", "minimum": 1, "maximum": 30},
		}, "job_id", "operation_id", "device_id", "pid", "process_name", "expected_script_sha256", "timeout_seconds"),
	}, func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args fridainspect.ScriptExecuteRequest
		if err := decodeArguments(request, &args); err != nil {
			return nil, err
		}
		result, err := r.core.ExecuteFridaScript(ctx, args)
		if err != nil {
			return nil, err
		}
		return structuredResult(result)
	})

	r.addTool(&mcp.Tool{
		Name:        "frida_script_receipt",
		Description: "Read the durable local receipt and Job state for one Frida script operation. This is local-only and remains available even if the Frida runtime is no longer installed or verified. It never contacts an Android device or retries execution.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &openWorld},
		InputSchema: objectSchema(map[string]any{
			"job_id":       map[string]any{"type": "string", "minLength": 1},
			"operation_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 160},
		}, "job_id", "operation_id"),
	}, func(_ context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct {
			JobID       string `json:"job_id"`
			OperationID string `json:"operation_id"`
		}
		if err := decodeArguments(request, &args); err != nil {
			return nil, err
		}
		result, err := r.core.FridaScriptReceipt(args.JobID, args.OperationID)
		if err != nil {
			return nil, err
		}
		return structuredResult(result)
	})

	r.addTool(&mcp.Tool{
		Name:        "frida_script_reconcile",
		Description: "Reconcile a Frida Job left in running state after interruption using its durable local receipt. If a valid applied receipt exists, finalize the Job as applied; if the receipt is missing, started-only or uncertain, finalize as uncertain. Local bookkeeping only: it never contacts a device, replays a script, or changes the target.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &additive, IdempotentHint: true, OpenWorldHint: &openWorld},
		InputSchema: objectSchema(map[string]any{
			"job_id":       map[string]any{"type": "string", "minLength": 1},
			"operation_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 160},
		}, "job_id", "operation_id"),
	}, func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct {
			JobID       string `json:"job_id"`
			OperationID string `json:"operation_id"`
		}
		if err := decodeArguments(request, &args); err != nil {
			return nil, err
		}
		result, err := r.core.ReconcileFridaScript(ctx, args.JobID, args.OperationID)
		if err != nil {
			return nil, err
		}
		return structuredResult(result)
	})
}
