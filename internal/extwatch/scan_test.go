package extwatch

import (
	"path/filepath"
	"testing"
)

// Scan finds the profiles below each root (a Chromium browser's User Data,
// a Firefox folder whose profiles are two down, an Opera folder that is
// itself the profile) and never goes into a folder skip refuses (a fake
// profile holding a bait): not even to see whether it's a profile.
func TestScanFindsProfilesAndSkipsWhatItIsTold(t *testing.T) {
	local, roam := t.TempDir(), t.TempDir()
	data := filepath.Join(local, "Vendor", "Browser", "User Data")
	real, decoy := filepath.Join(data, "Default"), filepath.Join(data, "Profile 9")
	for _, p := range []string{real, decoy} {
		write(t, filepath.Join(p, "Preferences"), `{"extensions":{"settings":{"`+idStore+`":{"location":1,"path":"`+idStore+`\\1_0"}}}}`)
	}
	write(t, filepath.Join(data, "System Profile", "Preferences"), `{"extensions":{"settings":{"`+idPolicy+`":{"location":1}}}}`)
	write(t, filepath.Join(data, "Local State"), `{}`)
	fox := filepath.Join(roam, "Fox", "Profiles", "x.default-release")
	write(t, filepath.Join(fox, "extensions.json"), `{"addons":[{"id":"a@b","type":"extension","location":"app-profile","active":true,"signedState":2}]}`)
	single := filepath.Join(roam, "Single")
	write(t, filepath.Join(single, "Preferences"), `{"extensions":{"settings":{"`+idUnpacked+`":{"location":4,"path":"C:\\x"}}}}`)

	var asked []string
	skip := func(dir string) bool {
		asked = append(asked, dir)
		return dir == decoy
	}
	roots := []Root{
		{Browser: "Br", Dir: data, Account: "alex"},
		{Browser: "Br", Dir: data, Account: "alex"}, // (the same folder twice: two baits name it)
		{Browser: "Fox", Dir: filepath.Join(roam, "Fox"), Account: "alex"},
		{Browser: "One", Dir: single, Account: "alex"},
	}
	found := map[string]Extension{}
	for _, x := range Scan(roots, nil, nil, skip) {
		if _, dup := found[x.Key()]; dup {
			t.Errorf("%s found twice", x.Key())
		}
		found[x.Key()] = x
	}
	if len(found) != 3 {
		t.Fatalf("found %d: %+v; want the real profile's, the Firefox add-on and the single profile's", len(found), found)
	}
	for _, x := range found {
		switch x.Browser {
		case "Br":
			if x.ProfileDir != real {
				t.Errorf("Chromium extension from %s", x.ProfileDir)
			}
		case "Fox":
			if x.ProfileDir != fox || x.ID != "a@b" {
				t.Errorf("Firefox add-on read as %+v", x)
			}
		case "One":
			if x.ProfileDir != single || x.Source != SourceUnpacked {
				t.Errorf("single-profile extension read as %+v", x)
			}
		}
	}
	sawDecoy := false
	for _, d := range asked {
		if d == decoy {
			sawDecoy = true
		}
	}
	if !sawDecoy {
		t.Error("the fake profile was never put to skip")
	}
}

func TestVendorOf(t *testing.T) {
	local, roam := `C:\Users\a\AppData\Local`, `C:\Users\a\AppData\Roaming`
	for root, want := range map[string]string{
		local + `\Vendor\Browser\User Data`: `Vendor\Browser`,
		roam + `\Fox\Firefox`:               `Fox\Firefox`,
		local + `\Solo`:                     `Solo`,
		local:                               ``,
		`D:\Elsewhere\User Data`:            ``,
	} {
		if got := VendorOf(root, local, roam); got != want {
			t.Errorf("VendorOf(%s) = %q, want %q", root, got, want)
		}
	}
}

func TestBrowserName(t *testing.T) {
	for in, want := range map[string]string{
		"your Chrome": "Chrome", "your Vivaldi browser profile": "Vivaldi", "your Firefox profile": "Firefox", "Edge": "Edge",
	} {
		if got := BrowserName(in); got != want {
			t.Errorf("BrowserName(%q) = %q, want %q", in, got, want)
		}
	}
}
