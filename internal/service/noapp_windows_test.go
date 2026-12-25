package service

import (
	"testing"

	"decoyline/internal/notify"
	"decoyline/internal/paths"
)

// With no desktop app, nothing named aba-app.exe in the install folder is
// started on an alert, nor counted as Decoyline's own program.
func TestNoDesktopAppIsStartedOrTrusted(t *testing.T) {
	if paths.DesktopApp {
		t.Fatal("paths.DesktopApp is on: Decoyline has no desktop app")
	}
	if appReady() == nil {
		t.Error("the service would start a desktop app on an alert")
	}
	if notify.AppAvailable() {
		t.Error("the notifications would start a desktop app")
	}
	if (&server{}).OwnAppFile(paths.InstalledApp()) {
		t.Error("an aba-app.exe in the install folder would count as Decoyline itself")
	}
}
