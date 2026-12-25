//go:build !windows

package extwatch

// Decoyline is Windows-only: on other systems no policies or registry are
// looked at (the profile reading and assessing still build and test there).
func systemSources([]Vendor, []string) []Extension { return nil }
