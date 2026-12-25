package service

import (
	"fmt"

	"decoyline/internal/detect"
	"decoyline/internal/engine"
	"decoyline/internal/netrec"
)

// kernelStopped: the kernel's record of program starts was stopped by
// something other than Decoyline while Decoyline ran (netrec.KernelStarts.OnStop).
// Until it runs again, Decoyline can't confirm which program started which: a
// warning (critical once it's stopped again within the hour), saying
// whether Decoyline started it again. Never for Decoyline's own stop
// (an update, a restart), nor at start-up where it couldn't start.
func (s *server) kernelStopped(st netrec.KernelStop) {
	s.log.Printf("process record: something other than Decoyline stopped the system's own process events (%s); started again: %v %s", st.Why, st.Back, st.Failed)
	// (Each stop is news: stops close together join one alert, which is
	// critical once it was stopped again within the hour.)
	b := &detect.Blind{Kind: engine.ProcessRecordKind, Key: fmt.Sprintf("processrecord-stop-%d", st.At.UnixNano()), Target: "the system's record of program starts",
		Strong:  st.Count > 1,
		Setting: `the "Decoyline Process Starts" recording`,
		What:    "stopped the system's record of program starts, which Decoyline uses to confirm which program started which"}
	if st.Back {
		b.Done = "Decoyline started it again"
	} else {
		b.Done = "Decoyline couldn't start it again (" + st.Failed + "): it keeps trying"
	}
	if st.Count > 1 {
		b.Done += fmt.Sprintf(". It is being stopped again and again: %d times within the last hour", st.Count)
	}
	oa := &detect.Access{Time: st.At, Op: detect.OpBlind, Blind: b}
	s.safe("process record watch", func() { s.eng.HandleAccess(oa) })
}
