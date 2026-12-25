package doctor

import (
	"fmt"
	"strings"

	"decoyline/internal/dataguard"
	"decoyline/internal/plainerr"
)

const dataFolderCheck = "Protected folder"

// checkDataFolder: Decoyline's data folder is administrators' (root's) only
// (package dataguard), said plainly when it isn't; `aba doctor --fix` (or
// the app's "Fix it") closes it again. A change to the settings made
// without Decoyline meanwhile is named too.
func checkDataFolder(admin bool, add func(l Level, name, detail, fix string)) {
	if !admin {
		return // (only an administrator can look at its permissions)
	}
	if err := dataguard.Check(); err != nil {
		e := plainerr.Lookup(plainerr.Classify(err))
		if e.Cause == plainerr.Unknown {
			e = plainerr.Lookup(plainerr.DataFolderOpen)
		}
		add(Problem, dataFolderCheck, e.What+" "+e.Why+" ("+plainerr.Details(err)+")", "aba doctor --fix")
		return
	}
	add(OK, dataFolderCheck, "only administrators can change Decoyline's settings", "")
}

// fixDataFolder closes the data folder again when it's open.
func fixDataFolder() []string {
	if dataguard.Check() == nil {
		return nil
	}
	rep, err := dataguard.Heal()
	if err != nil {
		return []string{"could not close Decoyline's protected folder again: " + plainerr.Details(err)}
	}
	out := []string{fmt.Sprintf("closed Decoyline's protected folder to other accounts again (%d files and folders checked)", rep.Folder.Checked)}
	if c := rep.Change; c != nil && !c.Empty() {
		var names []string
		for _, l := range c.TrustedAdded {
			names = append(names, l.Path+l.Signer)
		}
		out = append(out, "while it was open, Decoyline's settings were changed by something else"+
			map[bool]string{true: " (added to the Trusted list: " + strings.Join(names, ", ") + ")", false: ""}[len(names) > 0]+
			": open Decoyline to undo or keep the change")
	}
	return out
}
