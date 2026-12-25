package service

import (
	"os"
	"runtime"

	"decoyline/internal/paths"
)

// hint is where to change something, for a health check or a note in a
// report: in the desktop app when it's installed (Windows), where these
// words are read; else the command.
func hint(inApp, command string) string {
	if runtime.GOOS == "windows" {
		if _, err := os.Stat(paths.InstalledApp()); err == nil {
			return "in Decoyline: " + inApp
		}
	}
	return "`" + command + "`"
}
