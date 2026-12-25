//go:build !darwin

package baits

import (
	"path/filepath"

	"decoyline/internal/paths"
)

// PlacesFile is the installed bait places file: next to the program, in a
// folder only administrators (root) can change.
func PlacesFile() string { return filepath.Join(paths.InstallDir(), PlacesFileName) }
