//go:build !windows

package engine

import "decoyline/internal/procinfo"

func hasTTY(pid uint32) bool { return procinfo.TTY(pid) != 0 }
