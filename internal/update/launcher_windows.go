package update

import (
	"decoyline/internal/install"
	"decoyline/internal/paths"
)

func installedApp() string            { return paths.InstalledApp() }
func appIsWanted() bool               { return install.AppWanted() }
func installAppFile(src string) error { return install.InstallApp(src) }
