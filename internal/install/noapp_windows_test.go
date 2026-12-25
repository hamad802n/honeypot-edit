package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"decoyline/internal/paths"
)

// Decoyline has no desktop app: an aba-app.exe next to aba.exe (whoever put it
// there) is never installed, in a build from source or a release.
func TestNoDesktopAppIsInstalled(t *testing.T) {
	if paths.DesktopApp {
		t.Fatal("paths.DesktopApp is on: Decoyline has no desktop app")
	}
	dir := t.TempDir()
	self := filepath.Join(dir, paths.CLIExe)
	planted := filepath.Join(dir, paths.AppExe)
	if err := os.WriteFile(planted, []byte("MZ not ours"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, beforeErr := os.Stat(paths.InstalledApp())
	for _, version := range []string{"dev", "v1.2.3"} {
		got, err := installApp(self, version)
		if err != nil || !strings.Contains(got, "no desktop app") {
			t.Errorf("installApp(%s) = %q, %v; want it to say there's no desktop app", version, got, err)
		}
	}
	after, afterErr := os.Stat(paths.InstalledApp())
	if (beforeErr == nil) != (afterErr == nil) || (afterErr == nil && !after.ModTime().Equal(before.ModTime())) {
		t.Errorf("the installed app changed: %v -> %v", beforeErr, afterErr)
	}
}

// Setup no longer deletes C:\Program Files\Honeypot or the \Honeypot tasks
// (the original project's first name, checked by nothing but the name).
func TestSetupLeavesHoneypotAlone(t *testing.T) {
	b, err := os.ReadFile("install_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, bad := range []string{`"Honeypot")`, `\Honeypot\Responder`, `\Honeypot\Notify`, "`\\Honeypot`"} {
		if strings.Contains(src, bad) {
			t.Errorf("install_windows.go still has %s", bad)
		}
	}
}
