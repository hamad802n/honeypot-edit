// Package extwatch keeps a list of the browser extensions of the people
// Decoyline protects, and says which new ones need a look.
//
// Decoyline can't see what an extension does inside the browser: an extension
// steals through the browser itself (the pages and cookies it's allowed to
// read), so it never opens a bait. What can be seen is how an extension got
// there and what it may do. Malicious extensions mostly arrive in a few ways
// that honest ones rarely use:
//
//   - forced on by a policy setting (ExtensionInstallForcelist), so the person
//     can't remove it from the browser;
//   - loaded from a folder (developer mode) or through the command line
//     (--load-extension), or temporarily (Firefox);
//   - added by another program on the PC (the registry, a preferences file,
//     Firefox's foreignInstall), not from inside the browser;
//   - not signed by Mozilla (Firefox).
//
// Each extension found is assessed (Assess) from that and from its risky
// permissions (reading every website, cookies, web traffic, the clipboard,
// talking to programs on the PC). The service scans now and then, keeps
// what it found (Inventory, in Decoyline's admin-only data folder) and raises
// an alert for an extension it hasn't seen before, or one whose risk went up.
//
// Only the service scans: it is the one Decoyline process that may come near
// the baits (fake browser profiles sit next to the real ones), and the caller
// passes a skip function so that no profile holding a bait is ever opened.
package extwatch

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"decoyline/internal/config"
	"decoyline/internal/paths"
)

// Source is how an extension got into the browser.
type Source string

const (
	SourceStore     Source = "store"        // installed from the browser's add-on store, from inside the browser
	SourceExternal  Source = "external"     // added by another program (registry, a preferences file, Firefox foreignInstall)
	SourcePolicy    Source = "policy"       // forced on by a policy setting
	SourceUnpacked  Source = "unpacked"     // loaded from a folder on disk (developer mode)
	SourceCmdLine   Source = "command-line" // loaded through --load-extension
	SourceTemporary Source = "temporary"    // Firefox: loaded temporarily (about:debugging)
	SourceBuiltIn   Source = "built-in"     // part of the browser: never reported
)

// Words is how a Source is said in an alert.
func (s Source) Words() string {
	switch s {
	case SourceStore:
		return "Installed from the browser's add-on store"
	case SourceExternal:
		return "Added by another program on this PC, not from inside the browser"
	case SourcePolicy:
		return "Forced on by a policy setting, so it can't be removed from inside the browser (malware uses this to keep an extension installed)"
	case SourceUnpacked:
		return "Loaded from a folder on disk (developer mode), not from a store"
	case SourceCmdLine:
		return "Loaded through the browser's command line (--load-extension), the way malware slips one in"
	case SourceTemporary:
		return "Loaded temporarily from a file (Firefox's debugging page)"
	case SourceBuiltIn:
		return "Part of the browser itself"
	}
	return "Added in a way Decoyline doesn't recognise"
}

// Extension is one extension in one browser profile, or one that a policy or
// a registry entry adds to a browser (Profile "policy" or "registry").
type Extension struct {
	Browser     string   `json:"browser"`
	Profile     string   `json:"profile"`              // the profile's folder name, "policy" or "registry"
	ProfileDir  string   `json:"profileDir,omitempty"` // the profile's folder
	Account     string   `json:"account,omitempty"`    // whose profile it is
	ID          string   `json:"id"`
	Name        string   `json:"name,omitempty"`
	Version     string   `json:"version,omitempty"`
	Source      Source   `json:"source"`
	Where       string   `json:"where,omitempty"` // its folder, or the registry key that adds it
	Enabled     bool     `json:"enabled"`
	Unsigned    bool     `json:"unsigned,omitempty"`    // Firefox: not signed by Mozilla
	AllSites    bool     `json:"allSites,omitempty"`    // may read and change every website
	Permissions []string `json:"permissions,omitempty"` // the risky permissions it asks for (riskyPerms)
}

// Key tells extensions apart across scans: the same extension in another
// profile, or added another way (a policy), is another one.
func (x Extension) Key() string {
	return strings.ToLower(x.Browser + "|" + x.Profile + "|" + x.ProfileDir + "|" + x.ID)
}

// Label is the extension as an alert names it.
func (x Extension) Label() string {
	if x.Name != "" {
		return x.Name
	}
	return x.ID
}

// riskyPerms are the permissions worth naming, and what each lets it do.
var riskyPerms = map[string]string{
	"cookies":                             "read your cookies (and so stay signed in as you)",
	"webRequest":                          "watch your web traffic",
	"webRequestBlocking":                  "change your web traffic",
	"declarativeNetRequestWithHostAccess": "redirect your web traffic",
	"debugger":                            "control pages through the browser's debugger",
	"nativeMessaging":                     "talk to programs on your PC",
	"clipboardRead":                       "read your clipboard",
	"proxy":                               "send your traffic through a proxy",
	"management":                          "manage your other extensions",
	"history":                             "read your browsing history",
	"privacy":                             "change your privacy settings",
	"downloads":                           "start downloads",
}

// stealing are the risky permissions that, with access to every site, are
// how extensions take accounts: a new one like that from the store is worth
// a look too.
var stealing = map[string]bool{"cookies": true, "webRequest": true, "webRequestBlocking": true,
	"declarativeNetRequestWithHostAccess": true, "debugger": true, "nativeMessaging": true, "clipboardRead": true, "proxy": true}

// Assess is how worrying extension x is, and why, in plain words.
func Assess(x Extension) (config.Tier, []string) {
	why := []string{x.Source.Words() + "."}
	if x.AllSites {
		why = append(why, "It can read and change everything on every website you visit, including what you type into them.")
	}
	if len(x.Permissions) > 0 {
		var can []string
		for _, p := range x.Permissions {
			can = append(can, riskyPerms[p])
		}
		why = append(why, "It can also "+strings.Join(can, ", ")+".")
	}
	if x.Unsigned {
		why = append(why, "Mozilla hasn't signed it.")
	}
	if !x.Enabled {
		why = append(why, "It's switched off at the moment (a browser keeps an extension another program added switched off until you approve it).")
	}
	tier := config.TierInfo
	switch x.Source {
	case SourcePolicy, SourceUnpacked, SourceCmdLine, SourceTemporary:
		tier = config.TierCritical
	case SourceExternal:
		tier = config.TierWarn
		if x.AllSites || len(x.Permissions) > 0 {
			tier = config.TierCritical
		}
	default:
		if x.AllSites && x.steals() {
			tier = config.TierWarn
		}
	}
	if x.Unsigned && tier == config.TierInfo {
		tier = config.TierWarn
	}
	return tier, why
}

func (x Extension) steals() bool {
	for _, p := range x.Permissions {
		if stealing[p] {
			return true
		}
	}
	return false
}

// HowToRemove says where to take extension x away.
func HowToRemove(x Extension) string {
	switch x.Profile {
	case "policy":
		return "A policy in the registry adds it (" + x.Where + "): delete that entry, then restart " + x.Browser + " and remove the extension there."
	case "registry":
		return "A registry entry adds it (" + x.Where + "): delete that key, then remove the extension in " + x.Browser + "."
	}
	page := "the extensions page"
	switch x.Browser {
	case "Chrome", "Chromium":
		page = "chrome://extensions"
	case "Edge":
		page = "edge://extensions"
	case "Brave":
		page = "brave://extensions"
	case "Vivaldi":
		page = "vivaldi://extensions"
	case "Opera", "Opera GX":
		page = "opera://extensions"
	case "Firefox":
		page = "about:addons"
	}
	s := "Open " + page + " in " + x.Browser
	if x.Profile != "" {
		s += " (profile " + x.Profile + ")"
	}
	s += " and remove it."
	if x.Source == SourceUnpacked && x.Where != "" {
		s += " Its files are in " + x.Where + "."
	}
	return s
}

// ---- reading what a browser keeps about its extensions ----

// maxFile: a bigger preferences file, manifest or extensions.json than this
// is read only up to here (they're well under it).
const maxFile = 16 << 20

// readSmall reads up to maxFile of a plain file, never following it if it
// isn't one (a link to somewhere else, a device).
func readSmall(p string) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a plain file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxFile))
}

// chromiumSetting is what a Chromium profile's (Secure) Preferences keep
// about one extension, under extensions.settings.
type chromiumSetting struct {
	Location       int             `json:"location"`
	Path           string          `json:"path"`
	State          *int            `json:"state"`
	DisableReasons json.RawMessage `json:"disable_reasons"`
	Manifest       *manifest       `json:"manifest"`
}

// chromiumSource is how a Chromium extension got there, from its location
// (Chromium's ManifestLocation).
func chromiumSource(loc int) Source {
	switch loc {
	case 1: // INTERNAL: from inside the browser (its store)
		return SourceStore
	case 2, 3, 6: // EXTERNAL_PREF, EXTERNAL_REGISTRY, EXTERNAL_PREF_DOWNLOAD
		return SourceExternal
	case 4: // UNPACKED
		return SourceUnpacked
	case 7, 9: // EXTERNAL_POLICY_DOWNLOAD, EXTERNAL_POLICY
		return SourcePolicy
	case 8: // COMMAND_LINE
		return SourceCmdLine
	case 5, 10: // COMPONENT, EXTERNAL_COMPONENT
		return SourceBuiltIn
	}
	return ""
}

// merge adds what later (Secure Preferences, read after Preferences) says
// about an extension to s: a browser may keep some of an extension's
// settings in one file and the rest in the other, and the protected file's
// word wins where both have one.
func (s chromiumSetting) merge(later chromiumSetting) chromiumSetting {
	if later.Location != 0 {
		s.Location = later.Location
	}
	if later.Path != "" {
		s.Path = later.Path
	}
	if later.State != nil {
		s.State = later.State
	}
	if r := strings.TrimSpace(string(later.DisableReasons)); r != "" && r != "null" {
		s.DisableReasons = later.DisableReasons
	}
	if later.Manifest != nil {
		s.Manifest = later.Manifest
	}
	return s
}

// disabled reports whether a Chromium extension is switched off: state 0
// (older browsers), or any reason to keep it off (a number or a list).
func (s chromiumSetting) disabled() bool {
	if s.State != nil && *s.State == 0 {
		return true
	}
	r := strings.TrimSpace(string(s.DisableReasons))
	return r != "" && r != "0" && r != "[]" && r != "null"
}

// ChromiumProfile reads the extensions of one Chromium-family profile (its
// Preferences and Secure Preferences, and each extension's manifest.json).
// Built-in ones are left out.
func ChromiumProfile(browser, profileDir, account string) []Extension {
	settings := map[string]chromiumSetting{}
	for _, name := range []string{"Preferences", "Secure Preferences"} {
		b, err := readSmall(filepath.Join(profileDir, name))
		if err != nil {
			continue
		}
		var prefs struct {
			Extensions struct {
				Settings map[string]chromiumSetting `json:"settings"`
			} `json:"extensions"`
		}
		if json.Unmarshal(b, &prefs) != nil {
			continue
		}
		for id, s := range prefs.Extensions.Settings {
			settings[id] = settings[id].merge(s)
		}
	}
	var out []Extension
	for id, s := range settings {
		src := chromiumSource(s.Location)
		if src == "" || src == SourceBuiltIn || !validID(id) {
			continue
		}
		x := Extension{Browser: browser, Profile: filepath.Base(profileDir), ProfileDir: profileDir, Account: account,
			ID: id, Source: src, Enabled: !s.disabled()}
		dir := s.Path
		if dir != "" && !filepath.IsAbs(dir) {
			dir = filepath.Join(profileDir, "Extensions", dir)
		}
		m := s.Manifest
		if dir != "" {
			if fm, err := readManifest(dir); err == nil {
				m = fm
			}
		}
		if m != nil {
			x.Name, x.Version = m.name(dir), m.Version
			x.AllSites, x.Permissions = m.access()
		}
		if src == SourceUnpacked || src == SourceCmdLine {
			x.Where = dir
		}
		out = append(out, x)
	}
	return out
}

// validID: a Chromium extension ID is 32 letters a to p.
func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, r := range id {
		if r < 'a' || r > 'p' {
			return false
		}
	}
	return true
}

// manifest is the part of an extension's manifest.json that matters here.
type manifest struct {
	Name            string          `json:"name"`
	Version         string          `json:"version"`
	DefaultLocale   string          `json:"default_locale"`
	Permissions     []any           `json:"permissions"`
	HostPermissions []string        `json:"host_permissions"`
	ContentScripts  []contentScript `json:"content_scripts"`
}

type contentScript struct {
	Matches []string `json:"matches"`
}

func readManifest(dir string) (*manifest, error) {
	b, err := readSmall(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	b = []byte(strings.TrimPrefix(string(b), "\ufeff"))
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// name is the extension's name, looked up in its messages when the
// manifest names a message (__MSG_appName__) instead.
func (m *manifest) name(dir string) string {
	n := m.Name
	if !strings.HasPrefix(n, "__MSG_") || !strings.HasSuffix(n, "__") || dir == "" {
		return n
	}
	key := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(n, "__MSG_"), "__"))
	for _, loc := range []string{m.DefaultLocale, "en", "en_US"} {
		if loc == "" {
			continue
		}
		b, err := readSmall(filepath.Join(dir, "_locales", loc, "messages.json"))
		if err != nil {
			continue
		}
		var msgs map[string]struct {
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(string(b), "\ufeff")), &msgs) != nil {
			continue
		}
		for k, v := range msgs {
			if strings.ToLower(k) == key && v.Message != "" {
				return v.Message
			}
		}
	}
	return n
}

// access is whether the manifest reaches every website, and its risky
// permissions.
func (m *manifest) access() (bool, []string) {
	var perms, hosts []string
	for _, p := range m.Permissions {
		if s, ok := p.(string); ok {
			perms = append(perms, s)
		}
	}
	hosts = append(hosts, m.HostPermissions...)
	for _, c := range m.ContentScripts {
		hosts = append(hosts, c.Matches...)
	}
	return Access(perms, hosts)
}

// Access sorts permissions and host patterns into "every website" and the
// risky permissions (a host pattern may also sit among the permissions,
// as Manifest V2 and Firefox write them).
func Access(perms, hosts []string) (bool, []string) {
	all := false
	seen := map[string]bool{}
	var risky []string
	for _, p := range append(append([]string{}, perms...), hosts...) {
		if broadHost(p) {
			all = true
			continue
		}
		if _, ok := riskyPerms[p]; ok && !seen[p] {
			seen[p] = true
			risky = append(risky, p)
		}
	}
	sort.Strings(risky)
	return all, risky
}

// broadHost reports whether a host pattern matches every website.
func broadHost(p string) bool {
	p = strings.TrimSpace(p)
	if p == "<all_urls>" {
		return true
	}
	scheme, rest, ok := strings.Cut(p, "://")
	if !ok || (scheme != "*" && scheme != "http" && scheme != "https") {
		return false
	}
	host, _, _ := strings.Cut(rest, "/")
	return host == "*"
}

// firefoxAddon is what Firefox's extensions.json keeps about one add-on.
type firefoxAddon struct {
	ID             string `json:"id"`
	Version        string `json:"version"`
	Type           string `json:"type"`
	Location       string `json:"location"`
	Active         bool   `json:"active"`
	ForeignInstall bool   `json:"foreignInstall"`
	SignedState    *int   `json:"signedState"`
	Path           string `json:"path"`
	DefaultLocale  struct {
		Name string `json:"name"`
	} `json:"defaultLocale"`
	UserPermissions *struct {
		Permissions []string `json:"permissions"`
		Origins     []string `json:"origins"`
	} `json:"userPermissions"`
}

// firefoxSource is how a Firefox add-on got there.
func firefoxSource(a firefoxAddon) Source {
	switch {
	case a.Location == "app-builtin" || a.Location == "app-system-defaults" || a.Location == "app-system-addons":
		return SourceBuiltIn
	case a.Location == "app-temporary":
		return SourceTemporary
	case a.Location == "app-profile" && !a.ForeignInstall:
		return SourceStore
	}
	// app-global, app-system-share, app-system-user, winreg-app-user,
	// winreg-app-global, or put in the profile by another program.
	return SourceExternal
}

// FirefoxProfile reads the add-ons of one Firefox-family profile (its
// extensions.json). Built-in add-ons, themes and languages are left out.
func FirefoxProfile(browser, profileDir, account string) []Extension {
	b, err := readSmall(filepath.Join(profileDir, "extensions.json"))
	if err != nil {
		return nil
	}
	var doc struct {
		Addons []firefoxAddon `json:"addons"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	var out []Extension
	for _, a := range doc.Addons {
		src := firefoxSource(a)
		if a.Type != "extension" || a.ID == "" || src == SourceBuiltIn {
			continue
		}
		x := Extension{Browser: browser, Profile: filepath.Base(profileDir), ProfileDir: profileDir, Account: account,
			ID: a.ID, Name: a.DefaultLocale.Name, Version: a.Version, Source: src, Enabled: a.Active}
		// Signed by Mozilla: 2 (signed), 3 (system), 4 (privileged); a store
		// add-on below 1 means none at all.
		x.Unsigned = a.SignedState != nil && *a.SignedState <= 0 && src != SourceTemporary
		if a.UserPermissions != nil {
			x.AllSites, x.Permissions = Access(a.UserPermissions.Permissions, a.UserPermissions.Origins)
		}
		if src != SourceStore {
			x.Where = a.Path
		}
		out = append(out, x)
	}
	return out
}

// ---- what was found, kept between scans ----

// Item is an extension as the inventory keeps it.
type Item struct {
	Extension
	Tier      config.Tier `json:"tier"`
	Reasons   []string    `json:"reasons"`
	Remove    string      `json:"remove"`
	FirstSeen time.Time   `json:"firstSeen"`
}

// Inventory is every extension the last scan found.
type Inventory struct {
	Version int       `json:"version"`
	Scanned time.Time `json:"scanned"`
	Items   []Item    `json:"items"`
}

// inventoryVersion is the Inventory format.
const inventoryVersion = 1

var tierRank = map[config.Tier]int{config.TierInfo: 1, config.TierWarn: 2, config.TierCritical: 3}

// Compare puts what a scan found (now) against the last inventory (prev,
// nil before the first scan) and says what to raise an alert about: an
// extension not seen before, or one whose tier went up (an update that
// asks for more, a store extension now forced on by a policy). The first
// scan takes what's already there as known, except what's critical.
func Compare(prev *Inventory, now []Extension, at time.Time) (Inventory, []Item) {
	old := map[string]Item{}
	if prev != nil {
		for _, it := range prev.Items {
			old[it.Key()] = it
		}
	}
	next := Inventory{Version: inventoryVersion, Scanned: at}
	var raise []Item
	seen := map[string]bool{}
	for _, x := range now {
		k := x.Key()
		if seen[k] {
			continue
		}
		seen[k] = true
		tier, why := Assess(x)
		it := Item{Extension: x, Tier: tier, Reasons: why, Remove: HowToRemove(x), FirstSeen: at}
		was, known := old[k]
		if known {
			it.FirstSeen = was.FirstSeen
		}
		switch {
		case prev == nil:
			if tier == config.TierCritical {
				raise = append(raise, it)
			}
		case !known:
			raise = append(raise, it)
		case tierRank[tier] > tierRank[was.Tier]:
			raise = append(raise, it)
		}
		next.Items = append(next.Items, it)
	}
	sort.Slice(next.Items, func(i, j int) bool {
		a, b := next.Items[i], next.Items[j]
		if tierRank[a.Tier] != tierRank[b.Tier] {
			return tierRank[a.Tier] > tierRank[b.Tier]
		}
		return a.Key() < b.Key()
	})
	return next, raise
}

// File is where the service keeps the last scan's inventory: Decoyline's
// admin-only data folder (`aba extensions` reads it there, so the command
// line never opens a browser's files itself).
func File() string { return filepath.Join(paths.DataDir(), "extensions.json") }

// maxInventory: a bigger inventory file than this isn't Decoyline's.
const maxInventory = 8 << 20

// LoadInventory reads the inventory at file: nil when there's none yet
// (or it isn't one Decoyline wrote).
func LoadInventory(file string) *Inventory {
	b, err := readSmall(file)
	if err != nil || len(b) > maxInventory {
		return nil
	}
	var inv Inventory
	if json.Unmarshal(b, &inv) != nil || inv.Version != inventoryVersion {
		return nil
	}
	return &inv
}

// SaveInventory writes inv to file, the way Decoyline writes its data
// files (admin-only folder, replaced whole).
func SaveInventory(file string, inv Inventory) error {
	b, err := json.MarshalIndent(inv, "", " ")
	if err != nil {
		return err
	}
	return config.WriteDataFile(file, b)
}
