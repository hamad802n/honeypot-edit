package engine

import (
	"testing"
	"time"

	"decoyline/internal/detect"
)

// Refreshing decoys after an update (install.RefreshDecoys) and the bait
// upkeep the command line asks for (aba bait replant, add, remove, rename:
// done by the service since round 2, 2026-12-14) remove and plant baits
// from Decoyline's own process, the service: none of that is ever an alert. A
// copy of Decoyline doing the same, even as administrator, is judged like any
// program (V03).
func TestABAsOwnReplantIsNoAlert(t *testing.T) {
	e, o, p := honeyEngine(t)
	list := e.honeyPaths["documents-passwords"]
	if list == "" {
		t.Fatal("no bait")
	}
	for _, op := range []detect.Op{detect.OpDelete, detect.OpWrite, detect.OpRead} {
		e.HandleAccess(&detect.Access{Time: time.Now(), Op: op, Path: list, PID: e.SelfPID, Image: "/aba"})
	}
	if got := savedAlerts(o); len(got) != 0 {
		t.Fatalf("told: %s", got[0].Title)
	}
	if len(o.suspended) != 0 {
		t.Fatalf("frozen: %v", o.suspended)
	}
	o.self = p.curl
	o.elevated = true
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: list, PID: hyThief, Created: hyThief * 10, Image: p.curl})
	if got := savedAlerts(o); len(got) == 0 {
		t.Fatal("a copy of Decoyline as administrator reading a bait: no alert")
	}
}
