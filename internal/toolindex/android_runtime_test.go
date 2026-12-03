package toolindex

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func writeAndroidFixtureFile(t *testing.T, root, relative string, body []byte) string {
	t.Helper()
	path := filepath.Join(root, "runtime", "android", filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func makeAndroidRuntimeFixture(t *testing.T, root string, corruptArm64Pin bool) (string, string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("the checked-in Android runtime manifest describes Windows host executables")
	}

	adbPath := writeAndroidFixtureFile(t, root, "platform-tools/37.0.3/adb.exe", []byte("adb-fixture"))
	writeAndroidFixtureFile(t, root, "frida/python/3.14.10/python.exe", []byte("python-fixture"))
	writeAndroidFixtureFile(t, root, "frida/python/3.14.10/Lib/site-packages/frida_tools/repl.py", []byte("frida repl fixture"))
	writeAndroidFixtureFile(t, root, "frida/python/3.14.10/Lib/site-packages/frida/__init__.py", []byte("frida api fixture"))
	fridaPath := writeAndroidFixtureFile(t, root, "frida/python/3.14.10/Scripts/frida.exe", []byte("frida-host-fixture"))
	writeAndroidFixtureFile(t, root, "frida/python/3.14.10/Scripts/frida-ls-devices.exe", []byte("frida-ls-fixture"))
	writeAndroidFixtureFile(t, root, "frida/python/3.14.10/Scripts/frida-ps.exe", []byte("frida-ps-fixture"))
	arm64Body := []byte("frida-server-arm64-fixture")
	armBody := []byte("frida-server-arm-fixture")
	x86Body := []byte("frida-server-x86_64-fixture")
	writeAndroidFixtureFile(t, root, "frida/17.28.0/server/android-arm64/frida-server", arm64Body)
	writeAndroidFixtureFile(t, root, "frida/17.28.0/server/android-arm/frida-server", armBody)
	writeAndroidFixtureFile(t, root, "frida/17.28.0/server/android-x86_64/frida-server", x86Body)
	arm64Hash := sha256.Sum256(arm64Body)
	armHash := sha256.Sum256(armBody)
	x86Hash := sha256.Sum256(x86Body)
	arm64Pin := hex.EncodeToString(arm64Hash[:])
	if corruptArm64Pin {
		arm64Pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	}

	manifest := androidRuntimeManifest{
		PythonRuntime: androidPythonRuntime{
			Version: "3.14.10",
			Path:    "frida/python/3.14.10/python.exe",
			Source:  "https://www.python.org/",
		},
		Tools: []androidManifestTool{
			{Name: "adb", Version: "37.0.3", Path: "platform-tools/37.0.3/adb.exe", Source: "https://developer.android.com/tools/releases/platform-tools"},
			{Name: "frida-host", Version: "17.28.0", ToolsVersion: "14.13.2", Path: "frida/python/3.14.10/Scripts/frida.exe", Source: "https://pypi.org/project/frida/17.28.0/"},
			{Name: "frida-server", Version: "17.28.0", Architecture: "android-arm64", Path: "frida/17.28.0/server/android-arm64/frida-server", BinarySHA256: arm64Pin},
			{Name: "frida-server", Version: "17.28.0", Architecture: "android-arm", Path: "frida/17.28.0/server/android-arm/frida-server", BinarySHA256: hex.EncodeToString(armHash[:])},
			{Name: "frida-server", Version: "17.28.0", Architecture: "android-x86_64", Path: "frida/17.28.0/server/android-x86_64/frida-server", BinarySHA256: hex.EncodeToString(x86Hash[:])},
		},
	}
	body, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(root, "runtime", "android", "TOOLS-MANIFEST.json")
	if err := os.WriteFile(manifestPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return adbPath, fridaPath
}

func TestScanDiscoversProjectAndroidRuntimeFromManifest(t *testing.T) {
	root := t.TempDir()
	adbPath, fridaPath := makeAndroidRuntimeFixture(t, root, false)

	index, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	adb, ok := index.ByName("adb")
	if !ok || !adb.Available || adb.Source != "project" || filepath.Clean(adb.Path) != filepath.Clean(adbPath) {
		t.Fatalf("project ADB discovery failed: %+v", adb)
	}
	if adb.Version != "37.0.3" || adb.TrustStatus != "manifest-declared" {
		t.Fatalf("ADB manifest metadata missing: %+v", adb)
	}

	frida, ok := index.ByName("frida")
	if !ok || !frida.Available || frida.Source != "project" || filepath.Clean(frida.Path) != filepath.Clean(fridaPath) {
		t.Fatalf("project Frida discovery failed: %+v", frida)
	}
	if frida.Version != "17.28.0" || frida.RuntimeKind != "python-cli" || frida.HealthStatus != "runtime-profile-present" {
		t.Fatalf("Frida runtime profile not verified: %+v", frida)
	}
	if frida.InterpreterPath == "" || len(frida.RuntimeArtifacts) != 7 {
		t.Fatalf("Frida runtime dependencies missing: %+v", frida)
	}
}

func TestScanMarksFridaProfileUnverifiedWhenServerPinDrifts(t *testing.T) {
	root := t.TempDir()
	_, _ = makeAndroidRuntimeFixture(t, root, true)

	index, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	frida, ok := index.ByName("frida")
	if !ok || !frida.Available {
		t.Fatalf("Frida host should remain discoverable: %+v", frida)
	}
	if frida.HealthStatus != "identity-unverified" || frida.IdentityError == "" {
		t.Fatalf("Frida server pin drift was not surfaced: %+v", frida)
	}
}

func TestScanFindsCheckedInAndroidRuntime(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the checked-in Android host tools are Windows executables")
	}
	root, err := filepath.Abs(filepath.Clean(filepath.Join("..", "..")))
	if err != nil {
		t.Fatal(err)
	}
	index, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	adb, ok := index.ByName("adb")
	wantADB := filepath.Join(root, "runtime", "android", "platform-tools", "37.0.3", "adb.exe")
	if !ok || !adb.Available || adb.Source != "project" || filepath.Clean(adb.Path) != filepath.Clean(wantADB) {
		t.Fatalf("checked-in ADB was not selected: %+v", adb)
	}
	if adb.Version != "37.0.3" || adb.TrustStatus != "manifest-declared" {
		t.Fatalf("checked-in ADB metadata was not applied: %+v", adb)
	}

	frida, ok := index.ByName("frida")
	wantFrida := filepath.Join(root, "runtime", "android", "frida", "python", "3.14.10", "Scripts", "frida.exe")
	if !ok || !frida.Available || frida.Source != "project" || filepath.Clean(frida.Path) != filepath.Clean(wantFrida) {
		t.Fatalf("checked-in Frida host was not selected: %+v", frida)
	}
	if frida.Version != "16.7.19" || frida.HealthStatus != "runtime-profile-present" || len(frida.RuntimeArtifacts) != 7 {
		t.Fatalf("checked-in Frida runtime profile is not verified: %+v", frida)
	}
}

func TestResolveAndroidRuntimePathRejectsTraversalAndAbsolutePaths(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{"../outside.exe", "..\\outside.exe", "C:\\outside.exe", "/outside.exe"} {
		if _, err := resolveAndroidRuntimePath(root, path); err == nil {
			t.Fatalf("unsafe Android runtime path accepted: %q", path)
		}
	}
}

func TestCachedAndroidRuntimeTreeIdentityBindsPackageContents(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "pkg", "__pycache__"), 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(root, "pkg", "module.py")
	if err := os.WriteFile(source, []byte("version-one"), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(root, "pkg", "__pycache__", "module.pyc")
	if err := os.WriteFile(cache, []byte("bytecode-one"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := cachedAndroidRuntimeTreeIdentity(filepath.Join(root, "pkg"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, []byte("bytecode-two"), 0o600); err != nil {
		t.Fatal(err)
	}
	cacheOnly, err := cachedAndroidRuntimeTreeIdentity(filepath.Join(root, "pkg"))
	if err != nil {
		t.Fatal(err)
	}
	if first.SHA256 != cacheOnly.SHA256 {
		t.Fatal("Python bytecode cache must not affect the package identity")
	}
	if err := os.WriteFile(source, []byte("version-two-with-change"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := cachedAndroidRuntimeTreeIdentity(filepath.Join(root, "pkg"))
	if err != nil {
		t.Fatal(err)
	}
	if first.SHA256 == second.SHA256 {
		t.Fatal("Python package source changes must change the runtime identity")
	}
}
