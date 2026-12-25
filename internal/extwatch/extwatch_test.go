package extwatch

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"decoyline/internal/config"
)

const (
	idStore    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idUnpacked = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	idBuiltIn  = "cccccccccccccccccccccccccccccccc"
	idPolicy   = "dddddddddddddddddddddddddddddddd"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAssess(t *testing.T) {
	for _, c := range []struct {
		name string
		x    Extension
		want config.Tier
	}{
		{"forced by policy", Extension{Source: SourcePolicy, Enabled: true}, config.TierCritical},
		{"loaded from a folder", Extension{Source: SourceUnpacked, Enabled: true}, config.TierCritical},
		{"command line", Extension{Source: SourceCmdLine, Enabled: true}, config.TierCritical},
		{"firefox temporary", Extension{Source: SourceTemporary, Enabled: true}, config.TierCritical},
		{"another program, nothing risky", Extension{Source: SourceExternal}, config.TierWarn},
		{"another program, every site", Extension{Source: SourceExternal, AllSites: true}, config.TierCritical},
		{"another program, cookies", Extension{Source: SourceExternal, Permissions: []string{"cookies"}}, config.TierCritical},
		{"store, ordinary", Extension{Source: SourceStore, Enabled: true}, config.TierInfo},
		{"store, every site only", Extension{Source: SourceStore, Enabled: true, AllSites: true}, config.TierInfo},
		{"store, every site and history", Extension{Source: SourceStore, Enabled: true, AllSites: true, Permissions: []string{"history"}}, config.TierInfo},
		{"store, every site and cookies", Extension{Source: SourceStore, Enabled: true, AllSites: true, Permissions: []string{"cookies"}}, config.TierWarn},
		{"store, unsigned", Extension{Source: SourceStore, Enabled: true, Unsigned: true}, config.TierWarn},
	} {
		got, why := Assess(c.x)
		if got != c.want {
			t.Errorf("%s: tier %s, want %s (%v)", c.name, got, c.want, why)
		}
		if len(why) == 0 || why[0] != c.x.Source.Words()+"." {
			t.Errorf("%s: reasons %v don't start with how it got there", c.name, why)
		}
	}
	_, why := Assess(Extension{Source: SourceExternal, AllSites: true, Permissions: []string{"clipboardRead", "cookies"}})
	text := strings.Join(why, " ")
	for _, want := range []string{"every website", "read your clipboard", "read your cookies", "switched off"} {
		if !strings.Contains(text, want) {
			t.Errorf("reasons %q don't say %q", text, want)
		}
	}
}

func TestAccess(t *testing.T) {
	for _, c := range []struct {
		perms, hosts []string
		all          bool
		risky        []string
	}{
		{[]string{"storage", "tabs"}, nil, false, nil},
		{[]string{"<all_urls>"}, nil, true, nil},
		{nil, []string{"*://*/*"}, true, nil},
		{nil, []string{"https://*/*"}, true, nil},
		{nil, []string{"https://*.example.com/*", "file:///*"}, false, nil},
		{[]string{"cookies", "webRequest", "cookies", "storage"}, []string{"http://*/"}, true, []string{"cookies", "webRequest"}},
	} {
		all, risky := Access(c.perms, c.hosts)
		if all != c.all || !reflect.DeepEqual(risky, c.risky) {
			t.Errorf("Access(%v, %v) = %v %v, want %v %v", c.perms, c.hosts, all, risky, c.all, c.risky)
		}
	}
}

// A Chromium profile as Chrome writes it: settings in Preferences and Secure
// Preferences, a store extension's files under Extensions, an unpacked one
// somewhere else, and built-in ones that are never listed.
func TestChromiumProfile(t *testing.T) {
	root := t.TempDir()
	prof := filepath.Join(root, "User Data", "Profile 1")
	unpacked := filepath.Join(root, "dev", "ext")
	write(t, filepath.Join(prof, "Preferences"), `{"extensions":{"settings":{
		"`+idStore+`":{"location":1,"path":"`+idStore+`\\1.2_0"},
		"`+idBuiltIn+`":{"location":5,"path":"x"},
		"not-an-id":{"location":4,"path":"C:\\x"}
	}}}`)
	write(t, filepath.Join(prof, "Secure Preferences"), `{"extensions":{"settings":{
		"`+idStore+`":{"disable_reasons":[2]},
		"`+idUnpacked+`":{"location":4,"path":`+jsonString(unpacked)+`}
	}}}`)
	write(t, filepath.Join(prof, "Extensions", idStore, "1.2_0", "manifest.json"), "\ufeff"+`{"name":"__MSG_appName__","version":"1.2","default_locale":"fr",
		"permissions":["storage","cookies"],"host_permissions":["<all_urls>"]}`)
	write(t, filepath.Join(prof, "Extensions", idStore, "1.2_0", "_locales", "fr", "messages.json"), `{"AppName":{"message":"Coupons Faciles"}}`)
	write(t, filepath.Join(unpacked, "manifest.json"), `{"name":"Helper","version":"0.1","manifest_version":2,
		"permissions":["webRequest","https://*/*"],"content_scripts":[{"matches":["*://*/*"]}]}`)

	got := map[string]Extension{}
	for _, x := range ChromiumProfile("Chrome", prof, "alex") {
		got[x.ID] = x
	}
	if len(got) != 2 {
		t.Fatalf("found %v, want the store and the unpacked extension only", got)
	}
	s := got[idStore]
	if s.Name != "Coupons Faciles" || s.Version != "1.2" || s.Source != SourceStore || s.Enabled || !s.AllSites ||
		!reflect.DeepEqual(s.Permissions, []string{"cookies"}) || s.Profile != "Profile 1" || s.Account != "alex" || s.Where != "" {
		t.Errorf("store extension read as %+v", s)
	}
	u := got[idUnpacked]
	if u.Name != "Helper" || u.Source != SourceUnpacked || !u.Enabled || !u.AllSites || u.Where != unpacked ||
		!reflect.DeepEqual(u.Permissions, []string{"webRequest"}) {
		t.Errorf("unpacked extension read as %+v", u)
	}
}

func jsonString(s string) string { return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"` }

func TestFirefoxProfile(t *testing.T) {
	prof := filepath.Join(t.TempDir(), "abcd.default-release")
	write(t, filepath.Join(prof, "extensions.json"), `{"addons":[
		{"id":"store@x","version":"3","type":"extension","location":"app-profile","active":true,"signedState":2,
		 "defaultLocale":{"name":"Dark Reader"},"userPermissions":{"permissions":["storage"],"origins":["<all_urls>"]}},
		{"id":"pushed@x","version":"1","type":"extension","location":"app-profile","foreignInstall":true,"active":false,"signedState":2,
		 "path":"C:\\evil\\pushed.xpi","defaultLocale":{"name":"Pushed"},"userPermissions":{"permissions":["cookies"],"origins":[]}},
		{"id":"unsigned@x","version":"1","type":"extension","location":"app-profile","active":true,"signedState":0,"defaultLocale":{"name":"Unsigned"}},
		{"id":"temp@x","version":"1","type":"extension","location":"app-temporary","active":true,"signedState":0,"defaultLocale":{"name":"Temp"}},
		{"id":"reg@x","version":"1","type":"extension","location":"winreg-app-global","active":true,"signedState":2,"defaultLocale":{"name":"Reg"}},
		{"id":"formautofill@mozilla.org","type":"extension","location":"app-builtin","active":true},
		{"id":"theme@x","type":"theme","location":"app-profile","active":true}
	]}`)
	got := map[string]Extension{}
	for _, x := range FirefoxProfile("Firefox", prof, "alex") {
		got[x.ID] = x
	}
	if len(got) != 5 {
		t.Fatalf("found %d add-ons %v, want 5 (no built-in, no theme)", len(got), got)
	}
	want := map[string]struct {
		src      Source
		unsigned bool
	}{
		"store@x": {SourceStore, false}, "pushed@x": {SourceExternal, false}, "unsigned@x": {SourceStore, true},
		"temp@x": {SourceTemporary, false}, "reg@x": {SourceExternal, false},
	}
	for id, w := range want {
		if x := got[id]; x.Source != w.src || x.Unsigned != w.unsigned {
			t.Errorf("%s: source %s unsigned %v, want %s %v", id, x.Source, x.Unsigned, w.src, w.unsigned)
		}
	}
	if x := got["store@x"]; x.Name != "Dark Reader" || !x.AllSites || !x.Enabled {
		t.Errorf("store add-on read as %+v", x)
	}
	if x := got["pushed@x"]; x.Where != `C:\evil\pushed.xpi` || x.Enabled || !reflect.DeepEqual(x.Permissions, []string{"cookies"}) {
		t.Errorf("pushed add-on read as %+v", x)
	}
}

func TestCompare(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ordinary := Extension{Browser: "Chrome", Profile: "Default", ProfileDir: `C:\p\Default`, ID: idStore, Source: SourceStore, Enabled: true}
	forced := Extension{Browser: "Chrome", Profile: "policy", ID: idPolicy, Source: SourcePolicy, Enabled: true}

	// The first look: what's there is known, except what's critical.
	inv, raise := Compare(nil, []Extension{ordinary, forced, forced}, t0)
	if len(inv.Items) != 2 || len(raise) != 1 || raise[0].ID != idPolicy {
		t.Fatalf("first scan: %d items, raised %v; want 2 items and only the forced one raised", len(inv.Items), raise)
	}
	if inv.Items[0].ID != idPolicy {
		t.Errorf("most worrying first: got %s first", inv.Items[0].ID)
	}

	// Nothing new: nothing raised, and when each was first seen is kept.
	t1 := t0.Add(time.Hour)
	inv2, raise := Compare(&inv, []Extension{ordinary, forced}, t1)
	if len(raise) != 0 {
		t.Errorf("unchanged scan raised %v", raise)
	}
	for _, it := range inv2.Items {
		if !it.FirstSeen.Equal(t0) {
			t.Errorf("%s first seen %v, want %v", it.ID, it.FirstSeen, t0)
		}
	}

	// A new ordinary extension is news too (a note), and so is an update
	// that makes a known one riskier.
	newOne := ordinary
	newOne.Profile, newOne.ProfileDir = "Profile 2", `C:\p\Profile 2`
	riskier := ordinary
	riskier.AllSites, riskier.Permissions = true, []string{"cookies"}
	_, raise = Compare(&inv2, []Extension{riskier, forced, newOne}, t1.Add(time.Hour))
	if len(raise) != 2 {
		t.Fatalf("raised %v, want the new one and the riskier one", raise)
	}
	for _, it := range raise {
		if it.Remove == "" {
			t.Errorf("%s: no word on how to remove it", it.ID)
		}
	}
}

func TestHowToRemove(t *testing.T) {
	for _, c := range []struct {
		x    Extension
		want string
	}{
		{Extension{Browser: "Edge", Profile: "Default"}, "edge://extensions"},
		{Extension{Browser: "Firefox", Profile: "x.default"}, "about:addons"},
		{Extension{Browser: "Chrome", Profile: "policy", Where: `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`}, `HKLM\SOFTWARE\Policies`},
		{Extension{Browser: "Chrome", Profile: "Default", Source: SourceUnpacked, Where: `C:\dev\ext`}, `C:\dev\ext`},
	} {
		if got := HowToRemove(c.x); !strings.Contains(got, c.want) {
			t.Errorf("HowToRemove(%+v) = %q, want it to say %q", c.x, got, c.want)
		}
	}
}

func TestInventoryRoundTrip(t *testing.T) {
	file := filepath.Join(t.TempDir(), "extensions.json")
	if LoadInventory(file) != nil {
		t.Fatal("an inventory from nowhere")
	}
	inv, _ := Compare(nil, []Extension{{Browser: "Chrome", Profile: "Default", ID: idStore, Source: SourceStore, Enabled: true}}, time.Now().UTC())
	if err := SaveInventory(file, inv); err != nil {
		t.Fatal(err)
	}
	got := LoadInventory(file)
	if got == nil || len(got.Items) != 1 || got.Items[0].ID != idStore {
		t.Fatalf("read back %+v", got)
	}
	os.WriteFile(file, []byte(`{"version":99,"items":[]}`), 0o644)
	if LoadInventory(file) != nil {
		t.Error("took an inventory of another format")
	}
}
