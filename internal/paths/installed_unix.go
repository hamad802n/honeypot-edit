//go:build !windows

package paths

// InstalledPrograms are the installed Decoyline's programs on this machine
// (service, CLI, app).
func InstalledPrograms() []string {
	return []string{InstalledService(), InstalledCLI(), InstalledApp()}
}
