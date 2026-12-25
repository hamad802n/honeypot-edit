package engine

import "decoyline/internal/procinfo"

func init() { processDir = procinfo.Cwd }
