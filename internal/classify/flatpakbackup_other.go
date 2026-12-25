//go:build !linux

package classify

import "decoyline/internal/procinfo"

func FlatpakBackupStarter(uint32, string, int64, string, []procinfo.Ancestor) (string, procinfo.Ancestor) {
	return "", procinfo.Ancestor{}
}
