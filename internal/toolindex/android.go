package toolindex

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const JADXVersion = "0.7.1"
const JADXEngineSHA256 = "6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75"
const maxAndroidRuntimeManifestBytes int64 = 1 << 20
const maxAndroidRuntimeArtifactBytes int64 = 256 << 20

type RuntimeArtifact struct {
	Role           string `json:"role"`
	Path           string `json:"path"`
	SHA256         string `json:"sha256"`
	Size           int64  `json:"size"`
	Version        string `json:"version,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
}

type androidRuntimeManifest struct {
	PythonRuntime androidPythonRuntime  `json:"python_runtime"`
	Tools         []androidManifestTool `json:"tools"`
}

type androidPythonRuntime struct {
	Version       string `json:"version"`
	Path          string `json:"path"`
	SHA256Archive string `json:"sha256_archive"`
	Source        string `json:"source"`
}

type androidManifestTool struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	ToolsVersion  string `json:"tools_version"`
	Architecture  string `json:"architecture"`
	Path          string `json:"path"`
	BinarySHA256  string `json:"binary_sha256"`
	ArchiveSHA256 string `json:"archive_sha256"`
	Source        string `json:"source"`
}

func (m *androidRuntimeManifest) tool(name, architecture string) (androidManifestTool, bool) {
	if m == nil {
		return androidManifestTool{}, false
	}
	for _, item := range m.Tools {
		if !strings.EqualFold(strings.TrimSpace(item.Name), name) {
			continue
		}
		if architecture != "" && !strings.EqualFold(strings.TrimSpace(item.Architecture), architecture) {
			continue
		}
		return item, true
	}
	return androidManifestTool{}, false
}

func discoverAndroidRuntime(root string) ([]Tool, *androidRuntimeManifest, error) {
	manifest, err := loadAndroidRuntimeManifest(root)
	if err != nil {
		return nil, nil, err
	}
	adb := firstTool("adb", []string{"adb.exe", "adb"})
	frida := firstTool("frida", []string{"frida.exe", "frida"})
	if item, ok := manifest.tool("adb", ""); ok && strings.TrimSpace(item.Path) != "" {
		path, pathErr := resolveAndroidRuntimePath(root, item.Path)
		if pathErr != nil {
			return nil, nil, fmt.Errorf("Android runtime manifest adb path: %w", pathErr)
		}
		if candidate := projectAndroidRuntimeTool("adb", path); candidate.Available {
			adb = candidate
		}
	}
	if item, ok := manifest.tool("frida-host", ""); ok && strings.TrimSpace(item.Path) != "" {
		path, pathErr := resolveAndroidRuntimePath(root, item.Path)
		if pathErr != nil {
			return nil, nil, fmt.Errorf("Android runtime manifest Frida host path: %w", pathErr)
		}
		if candidate := projectAndroidRuntimeTool("frida", path); candidate.Available {
			frida = candidate
		}
	}
	return []Tool{adb, frida}, manifest, nil
}

func projectAndroidRuntimeTool(name, path string) Tool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxAndroidRuntimeArtifactBytes {
		return Tool{Name: name, Source: "missing"}
	}
	return projectTool(name, path)
}

func loadAndroidRuntimeManifest(root string) (*androidRuntimeManifest, error) {
	path := filepath.Join(root, "runtime", "android", "TOOLS-MANIFEST.json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat Android runtime manifest: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxAndroidRuntimeManifestBytes {
		return nil, fmt.Errorf("Android runtime manifest is not a bounded regular file")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Android runtime manifest: %w", err)
	}
	var manifest androidRuntimeManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return nil, fmt.Errorf("decode Android runtime manifest: %w", err)
	}
	if len(manifest.Tools) > 256 {
		return nil, fmt.Errorf("Android runtime manifest has too many tool entries")
	}
	seen := make(map[string]bool, len(manifest.Tools))
	for i := range manifest.Tools {
		item := &manifest.Tools[i]
		item.Name = strings.ToLower(strings.TrimSpace(item.Name))
		item.Version = strings.TrimSpace(item.Version)
		item.ToolsVersion = strings.TrimSpace(item.ToolsVersion)
		item.Architecture = strings.TrimSpace(item.Architecture)
		item.Path = strings.TrimSpace(item.Path)
		item.BinarySHA256 = strings.ToLower(strings.TrimSpace(item.BinarySHA256))
		item.ArchiveSHA256 = strings.ToLower(strings.TrimSpace(item.ArchiveSHA256))
		item.Source = strings.TrimSpace(item.Source)
		if item.Name == "" {
			return nil, fmt.Errorf("Android runtime manifest tool %d has no name", i)
		}
		key := item.Name + "|" + strings.ToLower(item.Architecture)
		if seen[key] {
			return nil, fmt.Errorf("Android runtime manifest contains duplicate tool %q architecture %q", item.Name, item.Architecture)
		}
		seen[key] = true
	}
	manifest.PythonRuntime.Version = strings.TrimSpace(manifest.PythonRuntime.Version)
	manifest.PythonRuntime.Path = strings.TrimSpace(manifest.PythonRuntime.Path)
	manifest.PythonRuntime.SHA256Archive = strings.ToLower(strings.TrimSpace(manifest.PythonRuntime.SHA256Archive))
	manifest.PythonRuntime.Source = strings.TrimSpace(manifest.PythonRuntime.Source)
	return &manifest, nil
}

// Manifest paths are relative to runtime/android. The absolute root field is ignored.
func resolveAndroidRuntimePath(root, relative string) (string, error) {
	relative = strings.TrimSpace(strings.ReplaceAll(relative, "\\", "/"))
	if relative == "" || strings.HasPrefix(relative, "/") || strings.Contains(relative, ":") {
		return "", fmt.Errorf("path must be relative to runtime/android")
	}
	clean := filepath.Clean(filepath.FromSlash(relative))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes runtime/android")
	}
	base, err := filepath.Abs(filepath.Join(root, "runtime", "android"))
	if err != nil {
		return "", fmt.Errorf("resolve runtime/android root: %w", err)
	}
	candidate, err := filepath.Abs(filepath.Join(base, clean))
	if err != nil {
		return "", fmt.Errorf("resolve manifest path: %w", err)
	}
	rel, err := filepath.Rel(base, candidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes runtime/android")
	}
	return filepath.Clean(candidate), nil
}

func applyAndroidRuntimeMetadata(root string, tools []Tool, manifest *androidRuntimeManifest) []Tool {
	if manifest == nil {
		return tools
	}
	adbSpec, hasADB := manifest.tool("adb", "")
	fridaSpec, hasFrida := manifest.tool("frida-host", "")
	for i := range tools {
		switch tools[i].Name {
		case "adb":
			if hasADB && tools[i].Source == "project" {
				tools[i].Version = nonEmpty(adbSpec.Version, tools[i].Version)
				tools[i].Provider = "Google"
				tools[i].CanonicalSource = nonEmpty(adbSpec.Source, "Android SDK Platform Tools")
				tools[i].License = "Android-SDK"
				tools[i].InstallScope = "project"
				tools[i].TrustStatus = "manifest-declared"
				tools[i].Capabilities = normalizeCapabilities(append(tools[i].Capabilities, "android-device", "runtime-mutation"))
			}
		case "frida":
			if hasFrida && tools[i].Source == "project" {
				applyFridaRuntimeProfile(root, &tools[i], manifest, fridaSpec)
			}
		}
	}
	return tools
}

func applyFridaRuntimeProfile(root string, tool *Tool, manifest *androidRuntimeManifest, host androidManifestTool) {
	tool.Version = nonEmpty(host.Version, tool.Version)
	tool.Provider = "Frida"
	tool.CanonicalSource = "https://frida.re/"
	tool.License = "wxWindows"
	tool.InstallScope = "project"
	tool.TrustStatus = "manifest-declared"
	tool.RuntimeKind = "python-cli"
	tool.Capabilities = normalizeCapabilities(append(tool.Capabilities, "dynamic-instrumentation", "trace", "runtime-mutation"))
	var problems []string
	artifacts := make([]RuntimeArtifact, 0, 7)

	if manifest.PythonRuntime.Path == "" {
		problems = append(problems, "Python runtime path is absent from manifest")
	} else if path, err := resolveAndroidRuntimePath(root, manifest.PythonRuntime.Path); err != nil {
		problems = append(problems, "Python runtime path is invalid: "+err.Error())
	} else if identity, err := cachedAndroidRuntimeIdentity(path); err != nil {
		problems = append(problems, "Python runtime identity unavailable: "+err.Error())
	} else {
		tool.InterpreterPath = path
		artifacts = append(artifacts, RuntimeArtifact{
			Role: "python-runtime", Path: path, SHA256: identity.SHA256,
			Size: identity.Size, Version: manifest.PythonRuntime.Version,
		})
	}

	if tool.InterpreterPath == "" {
		problems = append(problems, "Python site-packages cannot be resolved without the verified interpreter path")
	} else {
		sitePackages := filepath.Join(filepath.Dir(tool.InterpreterPath), "Lib", "site-packages")
		identity, err := cachedAndroidRuntimeTreeIdentity(sitePackages)
		if err != nil {
			problems = append(problems, "Python site-packages identity unavailable: "+err.Error())
		} else {
			artifacts = append(artifacts, RuntimeArtifact{
				Role: "python-site-packages", Path: sitePackages, SHA256: identity.SHA256,
				Size: identity.Size, Version: host.ToolsVersion,
			})
		}
	}

	for _, architecture := range []string{"android-arm64", "android-arm", "android-x86_64"} {
		server, ok := manifest.tool("frida-server", architecture)
		if !ok {
			problems = append(problems, "Frida server manifest entry missing for "+architecture)
			continue
		}
		if server.Version != "" && host.Version != "" && server.Version != host.Version {
			problems = append(problems, fmt.Sprintf("Frida host/server version mismatch for %s: host=%s server=%s", architecture, host.Version, server.Version))
		}
		path, err := resolveAndroidRuntimePath(root, server.Path)
		if err != nil {
			problems = append(problems, "Frida server path invalid for "+architecture+": "+err.Error())
			continue
		}
		identity, err := cachedAndroidRuntimeIdentity(path)
		if err != nil {
			problems = append(problems, "Frida server identity unavailable for "+architecture+": "+err.Error())
			continue
		}
		expected := strings.ToLower(strings.TrimSpace(server.BinarySHA256))
		artifacts = append(artifacts, RuntimeArtifact{
			Role: "frida-server-" + architecture, Path: path, SHA256: identity.SHA256,
			Size: identity.Size, Version: server.Version, ExpectedSHA256: expected,
		})
		if !isSHA256(expected) {
			problems = append(problems, "Frida server binary SHA-256 pin is missing or invalid for "+architecture)
		} else if identity.SHA256 != expected {
			problems = append(problems, "Frida server binary SHA-256 does not match manifest for "+architecture)
		}
	}
	for _, command := range []string{"frida-ls-devices", "frida-ps"} {
		path := filepath.Join(filepath.Dir(tool.Path), command+filepath.Ext(tool.Path))
		identity, err := cachedAndroidRuntimeIdentity(path)
		if err != nil {
			problems = append(problems, command+" identity unavailable: "+err.Error())
			continue
		}
		artifacts = append(artifacts, RuntimeArtifact{
			Role: "frida-cli-" + command, Path: path, SHA256: identity.SHA256,
			Size: identity.Size, Version: host.ToolsVersion,
		})
	}

	tool.RuntimeArtifacts = artifacts
	if len(problems) == 0 && tool.InterpreterPath != "" && len(artifacts) == 7 {
		tool.HealthStatus = "runtime-profile-present"
		tool.IdentityError = ""
		return
	}
	tool.HealthStatus = "identity-unverified"
	tool.IdentityError = strings.Join(problems, "; ")
	if tool.IdentityError == "" {
		tool.IdentityError = "Frida runtime profile is incomplete"
	}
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

var androidRuntimeIdentityCache sync.Map

// Frida server binaries are large. Cache verified identities by path, size and
// modification time so repeated ToolIndex scans do not re-hash them.
func cachedAndroidRuntimeIdentity(path string) (ExecutableIdentity, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return ExecutableIdentity{}, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxAndroidRuntimeArtifactBytes {
		return ExecutableIdentity{}, errors.New("runtime artifact is not a bounded regular file")
	}
	key := fmt.Sprintf("%s|%d|%d", strings.ToLower(filepath.Clean(path)), info.Size(), info.ModTime().UnixNano())
	if cached, ok := androidRuntimeIdentityCache.Load(key); ok {
		return cached.(ExecutableIdentity), nil
	}
	identity, err := executableIdentity(path)
	if err != nil {
		return ExecutableIdentity{}, err
	}
	after, err := os.Lstat(path)
	if err != nil {
		return ExecutableIdentity{}, err
	}
	if !after.Mode().IsRegular() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return ExecutableIdentity{}, errors.New("runtime artifact changed while hashing")
	}
	androidRuntimeIdentityCache.Store(key, identity)
	return identity, nil
}

// cachedAndroidRuntimeTreeIdentity binds the complete Python package tree,
// including native extensions and transitive CLI dependencies. Bytecode caches
// are excluded because Python creates them during ordinary imports.
func cachedAndroidRuntimeTreeIdentity(path string) (ExecutableIdentity, error) {
	rootInfo, err := os.Lstat(path)
	if err != nil {
		return ExecutableIdentity{}, err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return ExecutableIdentity{}, errors.New("runtime package root is not a regular directory")
	}
	type directoryState struct {
		path string
	}
	directories := []directoryState{{path: path}}
	digest := sha256.New()
	var total int64
	err = filepath.WalkDir(path, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == path {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("runtime package contains a symlink: %s", current)
		}
		if entry.IsDir() {
			if entry.Name() == "__pycache__" {
				return filepath.SkipDir
			}
			directories = append(directories, directoryState{path: current})
			return nil
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".pyc") {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() < 0 {
			return fmt.Errorf("runtime package contains a non-regular file: %s", current)
		}
		if info.Size() > maxAndroidRuntimeArtifactBytes || total > maxAndroidRuntimeArtifactBytes-info.Size() {
			return fmt.Errorf("runtime package exceeds the %d-byte limit", maxAndroidRuntimeArtifactBytes)
		}
		var fileSHA string
		if info.Size() == 0 {
			empty := sha256.Sum256(nil)
			fileSHA = hex.EncodeToString(empty[:])
		} else {
			identity, err := cachedAndroidRuntimeIdentity(current)
			if err != nil {
				return err
			}
			fileSHA = identity.SHA256
		}
		after, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if !after.Mode().IsRegular() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
			return fmt.Errorf("runtime package file changed while hashing: %s", current)
		}
		relative, err := filepath.Rel(path, current)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(digest, "%s\x00%d\x00%s\n", filepath.ToSlash(relative), info.Size(), fileSHA); err != nil {
			return err
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		return ExecutableIdentity{}, fmt.Errorf("hash runtime package tree: %w", err)
	}
	for _, directory := range directories {
		after, err := os.Lstat(directory.path)
		if err != nil {
			return ExecutableIdentity{}, err
		}
		if !after.IsDir() || after.Mode()&os.ModeSymlink != 0 {
			return ExecutableIdentity{}, fmt.Errorf("runtime package directory changed while hashing: %s", directory.path)
		}
	}
	return ExecutableIdentity{
		SHA256: hex.EncodeToString(digest.Sum(nil)), Size: total,
		ModifiedUTC: rootInfo.ModTime().UTC().Format(time.RFC3339Nano),
	}, nil
}

func JADXPaths(root string) (string, string) {
	return filepath.Join(root, "runtime", "android", "jadx-headless", JADXVersion, "jadx-headless-mcp-"+JADXVersion+"-all.jar"), filepath.Join(root, "patches", "jadx", "ReverseResearchJadxBridge.java")
}

// This is a composite interpreted profile, not an executable JAR. Discovery
// observes files/pins; only the original backend owner can start its worker.
func discoverJADX(root string, tools []Tool) Tool {
	jar, bridge := JADXPaths(root)
	t := Tool{Name: "jadx-headless", Path: bridge, Source: "project-interpreted", Version: JADXVersion, Architecture: "jvm-bytecode", Provider: "1013503897/jadx-headless-mcp", CanonicalSource: "https://github.com/1013503897/jadx-headless-mcp/tree/v0.7.1", License: "Apache-2.0 engine; MIT bridge", InstallScope: "project", TrustStatus: "engine-hash-pinned; bridge-identity-observed", RuntimeKind: "java-source-bridge", HealthStatus: "unavailable", Capabilities: []string{"android-static", "dex-decompile", "static-reference"}, Redistributable: true}
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.IdentityError = "native process-tree profile unsupported"
		return t
	}
	var java Tool
	for _, tool := range tools {
		if tool.Name == "java21" {
			java = tool
			break
		}
	}
	if !java.Available || java.HealthStatus != "identity-verified" {
		t.IdentityError = "existing Java21 profile unavailable"
		return t
	}
	t.InterpreterPath = java.Path
	compiler := "javac"
	if runtime.GOOS == "windows" {
		compiler += ".exe"
	}
	for _, entry := range []struct{ role, path string }{
		{"engine", jar}, {"bridge", bridge}, {"java", java.Path}, {"source-compiler", filepath.Join(filepath.Dir(java.Path), compiler)},
	} {
		info, err := os.Stat(entry.path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 128<<20 {
			t.IdentityError = "runtime component missing or outside profile: " + entry.role
			return t
		}
		id, err := executableIdentity(entry.path)
		if err != nil {
			t.IdentityError = "runtime identity unavailable: " + entry.role
			return t
		}
		if entry.role == "engine" && id.SHA256 != JADXEngineSHA256 {
			t.IdentityError = "engine differs from pinned profile"
			return t
		}
		t.RuntimeArtifacts = append(t.RuntimeArtifacts, RuntimeArtifact{Role: entry.role, Path: entry.path, SHA256: id.SHA256, Size: id.Size})
	}
	t.Available, t.HealthStatus = true, "runtime-profile-present"
	return t
}
