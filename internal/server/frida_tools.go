package server

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (r *Runtime) addFridaTools() {
	openWorld := true
	r.addTool(&mcp.Tool{
		Name:        "frida_devices_find",
		Description: "List devices visible to the project's verified Frida runtime (local, USB and remote), including OS metadata returned by read-only system-parameter queries. This does not start frida-server, attach to a process, inject code or change a target.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &openWorld},
		InputSchema: objectSchema(map[string]any{}),
	}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		result, err := r.core.FridaDevices(ctx)
		if err != nil {
			return nil, err
		}
		return structuredResult(result)
	})

	r.addTool(&mcp.Tool{
		Name:        "frida_targets_list",
		Description: "List running processes on one exact device_id returned by frida_devices_find. The device must still be present in a fresh enumeration. This does not attach, inject scripts, start a server or mutate the target.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &openWorld},
		InputSchema: objectSchema(map[string]any{
			"device_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 512},
		}, "device_id"),
	}, func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct {
			DeviceID string `json:"device_id"`
		}
		if err := decodeArguments(request, &args); err != nil {
			return nil, err
		}
		result, err := r.core.FridaProcesses(ctx, args.DeviceID)
		if err != nil {
			return nil, err
		}
		return structuredResult(result)
	})
}
