//go:build !linux

package classify

import "decoyline/internal/config"

// PathShadowPins: on Linux only (start_linux.go).
func PathShadowPins(uint32) []config.PathPin { return nil }
