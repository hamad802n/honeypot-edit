//go:build !windows && !linux

package baits

import "decoyline/internal/config"

// CleanRecent: macOS keeps the files you opened in lists of its own that
// Decoyline doesn't edit (Windows: recent_windows.go, Linux: recent_linux.go).
func CleanRecent(config.UserInfo, map[string]string) []string { return nil }

// RecentToBaits: nothing of the kind here.
func RecentToBaits(config.UserInfo, map[string]string) []string { return nil }
