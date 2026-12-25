package service

import (
	"path/filepath"
	"testing"

	"decoyline/internal/config"
)

// The extension scan leaves alone every folder holding a bait, inside a
// folder Decoyline made for baits, or above one: fake browser profiles sit
// next to the real ones.
func TestBaitFoldersKeepsTheScanAway(t *testing.T) {
	data := filepath.Join(`C:\Users\alex\AppData\Local\Google\Chrome\User Data`)
	st := &config.State{Baits: map[string]*config.BaitState{
		"chrome-extra":  {Files: []config.BaitFile{{Path: filepath.Join(data, "Profile 9", "Login Data")}}},
		"decoy-browser": {CreatedDirs: []string{`C:\Users\alex\AppData\Local\Chromium Lab`}},
		"nil":           nil,
	}}
	skip := baitFolders(st)
	for dir, want := range map[string]bool{
		filepath.Join(data, "Profile 9"):                                   true,  // holds a bait
		filepath.Join(data, "Default"):                                     false, // the real profile
		`C:\Users\alex\AppData\Local\Chromium Lab\User Data\Default`:       true,  // inside a folder Decoyline made
		`C:\Users\alex\AppData\Local\Chromium Lab`:                         true,
		`C:\Users\alex\AppData\Local\Chromium Lab Other\User Data\Default`: false,
	} {
		if got := skip(dir); got != want {
			t.Errorf("skip(%s) = %v, want %v", dir, got, want)
		}
	}
}
