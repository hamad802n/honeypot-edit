package extwatch

import (
	"os"
	"path/filepath"
	"strings"
)

// Root is a folder a browser keeps its profiles under. The program itself
// names no browser's folder (a program carrying such a list is what antivirus
// engines take for a password stealer: see baits' places_guard_test.go): the
// service gets the folders from the bait places file (baits.RealStores).
type Root struct {
	Browser string // "Chrome", "Firefox"
	Dir     string
	Account string // whose folder it is
}

// Vendor is where a browser's registry entries are, below SOFTWARE (and
// SOFTWARE\Policies): the browser's folder below the person's AppData,
// without "User Data" (VendorOf).
type Vendor struct {
	Browser string
	Key     string // e.g. the vendor and product, "Vendor\Product"
}

// VendorOf is the registry path a browser whose profiles are under root uses:
// root below one of bases (the person's local and roaming AppData), without
// a last "User Data". "" when root is under none of them.
func VendorOf(root string, bases ...string) string {
	for _, b := range bases {
		if b == "" {
			continue
		}
		rel, err := filepath.Rel(b, root)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			continue
		}
		if strings.EqualFold(filepath.Base(rel), "User Data") {
			rel = filepath.Dir(rel)
		}
		if rel == "." {
			return ""
		}
		return rel
	}
	return ""
}

// BrowserName is a store's name ("your Vivaldi browser profile", "your
// Chrome") as an alert names its browser ("Vivaldi", "Chrome").
func BrowserName(store string) string {
	s := strings.TrimPrefix(store, "your ")
	for _, cut := range []string{" browser profile", " profile", " browser"} {
		s = strings.TrimSuffix(s, cut)
	}
	return s
}

// Scan finds the extensions in every browser profile under roots, and the
// ones that policies and registry entries add for vendors (in the whole
// PC's registry and in the registry of each person in sids who's signed in).
//
// skip is asked about each folder before anything in it is opened, and a
// folder it says yes to is left alone: that's how a profile holding a bait
// (a fake profile Decoyline planted next to the real ones) is never touched.
// nil skips nothing (tests).
func Scan(roots []Root, vendors []Vendor, sids []string, skip func(dir string) bool) []Extension {
	var out []Extension
	done := map[string]bool{}
	for _, r := range roots {
		budget := maxDirs
		for _, p := range profilesUnder(r.Dir, skip, 0, &budget) {
			key := strings.ToLower(filepath.Clean(p.dir))
			if done[key] {
				continue
			}
			done[key] = true
			switch p.family {
			case chromium:
				out = append(out, ChromiumProfile(r.Browser, p.dir, r.Account)...)
			case firefox:
				out = append(out, FirefoxProfile(r.Browser, p.dir, r.Account)...)
			}
		}
	}
	return append(out, systemSources(vendors, sids)...)
}

// family is how a browser keeps its extensions.
type family int

const (
	chromium family = iota
	firefox
)

type profile struct {
	dir    string
	family family
}

// maxDepth: a browser's profiles are at most this far below the folder the
// bait places name (Firefox: <root>/Profiles/<profile>; Opera: the root is
// the profile). maxDirs: the most folders looked into below one root.
const (
	maxDepth = 3
	maxDirs  = 400
)

// profilesUnder finds the profile folders at or below dir: a Chromium
// profile holds a Preferences file, a Firefox one extensions.json. A profile
// isn't looked into further, nor is a link, nor a folder skip refuses.
func profilesUnder(dir string, skip func(string) bool, depth int, budget *int) []profile {
	if *budget <= 0 || (skip != nil && skip(dir)) {
		return nil
	}
	*budget--
	switch {
	case plainFile(filepath.Join(dir, "Preferences")):
		if strings.EqualFold(filepath.Base(dir), "System Profile") || strings.EqualFold(filepath.Base(dir), "Guest Profile") {
			return nil
		}
		return []profile{{dir, chromium}}
	case plainFile(filepath.Join(dir, "extensions.json")):
		return []profile{{dir, firefox}}
	}
	if depth >= maxDepth {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []profile
	for _, e := range ents {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		out = append(out, profilesUnder(filepath.Join(dir, e.Name()), skip, depth+1, budget)...)
	}
	return out
}

// plainFile reports whether p is a plain file (looked at, not opened).
func plainFile(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}
