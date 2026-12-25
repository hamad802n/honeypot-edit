package notify

import (
	"bytes"
	"encoding/json"
	"time"

	"decoyline/internal/paths"
)

// Withdraw takes down the notifications of alert id that Decoyline.app posted
// (withdraw.go): only Decoyline.app may, so it's asked to (aba-app --notify with
// a withdrawal). One shown through AppleScript stays: it's Script Editor's.
func Withdraw(id string) {
	if !ValidWithdraw(id) || !AppAvailable() {
		return
	}
	in, err := json.Marshal(appNote{Withdraw: tagsOf(id)})
	if err != nil {
		return
	}
	cmd := appCommand(paths.InstalledApp(), "--notify")
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(in)
	done, err := startKid(cmd)
	if err != nil {
		lastToastErr = err.Error()
		return
	}
	end := make(chan error, 1)
	go func() { end <- cmd.Wait() }()
	select {
	case <-end:
	case <-time.After(15 * time.Second):
		cmd.Process.Kill()
		<-end
	}
	done()
}
