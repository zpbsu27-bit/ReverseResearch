package fridainspect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"reverseresearch/internal/toolindex"
	"reverseresearch/internal/toolprocess"
)

const (
	DefaultTimeout = 8 * time.Second
	MaxTimeout     = 30 * time.Second
	maxOutputBytes = 4 << 20
	maxDevices     = 2000
	maxProcesses   = 20000
	maxLineBytes   = 4096
)

type Device struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	IDSHA256 string `json:"id_sha256"`
	OS       string `json:"os,omitempty"`
}

type Process struct {
	PID       uint32 `json:"pid"`
	Name      string `json:"name"`
	TargetRef string `json:"target_ref"`
}

type runner func(context.Context, string, []string, int, int, string) toolprocess.Result

type Manager struct {
	root            string
	hostPath        string
	interpreterPath string
	hostIdentity    string
	devicesPath     string
	processesPath   string
	run             runner
	timeout         time.Duration
}

func New(root string, index toolindex.Index) (*Manager, error) {
	frida, ok := index.ByName("frida")
	if !ok || !frida.Available || frida.HealthStatus != "runtime-profile-present" {
		reason := "Frida runtime profile is unavailable"
		if ok && frida.IdentityError != "" {
			reason += ": " + frida.IdentityError
		}
		return nil, errors.New(reason)
	}
	if frida.RuntimeKind != "python-cli" || !filepath.IsAbs(frida.Path) || !filepath.IsAbs(frida.InterpreterPath) ||
		!isSHA256(frida.ExecutableIdentity.SHA256) {
		return nil, errors.New("Frida host/Python runtime identity is incomplete")
	}
	artifacts := make(map[string]string, len(frida.RuntimeArtifacts))
	for _, artifact := range frida.RuntimeArtifacts {
		artifacts[artifact.Role] = artifact.Path
	}
	devicesPath := artifacts["frida-cli-frida-ls-devices"]
	processesPath := artifacts["frida-cli-frida-ps"]
	if !filepath.IsAbs(devicesPath) || !filepath.IsAbs(processesPath) {
		return nil, errors.New("Frida device/process CLI identities are missing from the verified runtime profile")
	}
	profileIdentity := fridaProfileIdentity(frida)
	if profileIdentity == "" {
		return nil, errors.New("Frida runtime profile is missing required pinned component identities")
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve project root: %w", err)
	}
	return &Manager{
		root: absolute, hostPath: filepath.Clean(frida.Path), interpreterPath: filepath.Clean(frida.InterpreterPath),
		hostIdentity: profileIdentity,
		devicesPath:  filepath.Clean(devicesPath), processesPath: filepath.Clean(processesPath),
		run: toolprocess.Run, timeout: DefaultTimeout,
	}, nil
}

func newManager(root, devicesPath, processesPath string, run runner, timeout time.Duration) *Manager {
	return &Manager{root: root, hostPath: "frida.exe", interpreterPath: "python.exe",
		hostIdentity: strings.Repeat("a", 64), devicesPath: devicesPath, processesPath: processesPath,
		run: run, timeout: timeout}
}

// Devices lists Frida-visible local, USB and remote descriptors. It does not
// attach to a target or start a Frida server.
func (m *Manager) Devices(ctx context.Context) ([]Device, error) {
	body, err := m.runCommand(ctx, "from frida_tools.lsd import main; main()", nil, "frida-ls-devices")
	if err != nil {
		return nil, err
	}
	return parseDevices(body)
}

// Processes lists running processes on a device selected from a fresh Frida
// device enumeration. It does not attach, inject or mutate the target.
func (m *Manager) Processes(ctx context.Context, deviceID string) ([]Process, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" || len(deviceID) > 512 || strings.ContainsAny(deviceID, "\x00\r\n") {
		return nil, errors.New("device_id is required and must be a single-line Frida device identifier")
	}
	devices, err := m.Devices(ctx)
	if err != nil {
		return nil, err
	}
	found := false
	for _, device := range devices {
		if device.ID == deviceID {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("Frida device %q is not present in the current device list", deviceID)
	}
	body, err := m.runCommand(ctx, "from frida_tools.ps import main; main()", []string{"-D", deviceID, "-j"}, "frida-ps")
	if err != nil {
		return nil, err
	}
	processes, err := parseProcesses(body)
	if err != nil {
		return nil, err
	}
	for i := range processes {
		processes[i].TargetRef = ProcessTargetRef(deviceID, processes[i].PID, processes[i].Name)
	}
	return processes, nil
}

func (m *Manager) runCommand(parent context.Context, entrypoint string, args []string, phase string) ([]byte, error) {
	timeout := m.timeout
	if timeout <= 0 || timeout > MaxTimeout {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	commandArgs := append([]string{"-c", entrypoint}, args...)
	result := m.run(ctx, m.interpreterPath, commandArgs, maxOutputBytes, 64<<10, m.root)
	if result.Truncated {
		return nil, fmt.Errorf("%s output exceeded the %d-byte limit", phase, maxOutputBytes)
	}
	if result.Err != nil || result.ExitCode != 0 {
		detail := strings.TrimSpace(string(result.Stderr))
		if detail == "" && result.Err != nil {
			detail = result.Err.Error()
		}
		if detail == "" {
			detail = fmt.Sprintf("exit code %d", result.ExitCode)
		}
		return nil, fmt.Errorf("%s failed: %s", phase, detail)
	}
	return result.Stdout, nil
}

var fridaDeviceColumns = regexp.MustCompile(`\s{2,}`)

func parseDevices(body []byte) ([]Device, error) {
	lines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
	out := make([]Device, 0)
	seen := make(map[string]bool)
	for lineNo, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > maxLineBytes {
			return nil, fmt.Errorf("Frida device row %d exceeds the line limit", lineNo+1)
		}
		fields := fridaDeviceColumns.Split(line, -1)
		if len(fields) < 3 {
			fields = strings.Fields(line)
		}
		if len(fields) < 3 || strings.EqualFold(strings.TrimSpace(fields[0]), "id") ||
			strings.HasPrefix(strings.TrimSpace(fields[0]), "-") {
			continue
		}
		id, kind, name := strings.TrimSpace(fields[0]), strings.TrimSpace(fields[1]), strings.TrimSpace(fields[2])
		if id == "" || kind == "" || name == "" || strings.ContainsAny(id, "\x00\r\n") || seen[id] {
			continue
		}
		device := Device{ID: id, IDSHA256: hashString(id), Type: kind, Name: name}
		if len(fields) > 3 {
			device.OS = strings.TrimSpace(fields[3])
		}
		seen[id] = true
		out = append(out, device)
		if len(out) > maxDevices {
			return nil, fmt.Errorf("Frida device count exceeds %d", maxDevices)
		}
	}
	return out, nil
}

func parseProcesses(body []byte) ([]Process, error) {
	var rows []struct {
		PID  uint64 `json:"pid"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("decode Frida process JSON: %w", err)
	}
	if len(rows) > maxProcesses {
		return nil, fmt.Errorf("Frida process count exceeds %d", maxProcesses)
	}
	out := make([]Process, 0, len(rows))
	seen := make(map[uint32]bool, len(rows))
	for i, row := range rows {
		if row.PID == 0 || row.PID > uint64(^uint32(0)) || strings.TrimSpace(row.Name) == "" {
			return nil, fmt.Errorf("Frida process row %d has an invalid PID or name", i+1)
		}
		pid := uint32(row.PID)
		if seen[pid] {
			continue
		}
		seen[pid] = true
		out = append(out, Process{PID: pid, Name: strings.TrimSpace(row.Name)})
	}
	return out, nil
}

func hashString(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func isSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, ch := range value {
		if !(ch >= '0' && ch <= '9') && !(ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

func ProcessTargetRef(deviceID string, pid uint32, processName string) string {
	return fmt.Sprintf("frida-process:%s:pid:%d:name:%s", hashString(strings.TrimSpace(deviceID)), pid, hashString(strings.TrimSpace(processName)))
}

func fridaProfileIdentity(tool toolindex.Tool) string {
	if !isSHA256(tool.ExecutableIdentity.SHA256) || len(tool.RuntimeArtifacts) != 7 {
		return ""
	}
	required := map[string]bool{
		"python-runtime":              false,
		"python-site-packages":        false,
		"frida-server-android-arm64":  false,
		"frida-server-android-arm":    false,
		"frida-server-android-x86_64": false,
		"frida-cli-frida-ls-devices":  false,
		"frida-cli-frida-ps":          false,
	}
	parts := []string{tool.ExecutableIdentity.SHA256}
	for _, artifact := range tool.RuntimeArtifacts {
		if !filepath.IsAbs(artifact.Path) || artifact.Size <= 0 || !isSHA256(artifact.SHA256) {
			return ""
		}
		if _, ok := required[artifact.Role]; !ok || required[artifact.Role] {
			return ""
		}
		required[artifact.Role] = true
		parts = append(parts, artifact.Role+"="+artifact.SHA256)
	}
	for _, present := range required {
		if !present {
			return ""
		}
	}
	sort.Strings(parts[1:])
	return hashString(strings.Join(parts, "|"))
}
