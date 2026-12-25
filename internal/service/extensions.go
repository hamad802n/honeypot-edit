package service

import (
	"strings"
	"time"

	"decoyline/internal/alerts"
	"decoyline/internal/baits"
	"decoyline/internal/config"
	"decoyline/internal/extwatch"
	"decoyline/internal/paths"
)

// extensionsEvery: how often the browsers' extensions are looked at. A
// scan reads a few small files per profile (package extwatch).
const extensionsEvery = 2 * time.Minute

// extensionsFile is the last scan's list of extensions (`aba extensions`
// shows it), in Decoyline's admin-only data folder.
func extensionsFile() string { return extwatch.File() }

// watchExtensions scans the protected people's browser extensions at the
// start and every extensionsEvery, and raises an alert for each new one
// (or one that became riskier): see package extwatch.
func (s *server) watchExtensions(done <-chan struct{}) {
	s.scanExtensions()
	t := time.NewTicker(extensionsEvery)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		s.scanExtensions()
	}
}

func (s *server) scanExtensions() {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil || s.eng == nil {
		return
	}
	st, err := config.LoadState()
	if err != nil {
		return
	}
	roots, vendors, sids := extensionRoots(cfg, st)
	found := extwatch.Scan(roots, vendors, sids, baitFolders(st))
	prev := extwatch.LoadInventory(extensionsFile())
	next, raise := extwatch.Compare(prev, found, time.Now())
	if err := extwatch.SaveInventory(extensionsFile(), next); err != nil {
		// Not kept, the next scan would tell the same news again: say it
		// once it can be kept.
		s.log.Printf("browser extensions: couldn't keep the list: %v", err)
		return
	}
	for _, it := range raise {
		s.extensionAlert(it, prev != nil)
	}
}

// extensionRoots is where the protected people's real browsers keep their
// profiles, from the bait places file (baits.RealStores: the program names
// no browser folder itself), their registry paths, and the people's IDs.
// Without the bait places file there's nothing: no browser is looked at.
func extensionRoots(cfg *config.Config, st *config.State) ([]extwatch.Root, []extwatch.Vendor, []string) {
	var roots []extwatch.Root
	var vendors []extwatch.Vendor
	var sids []string
	for _, u := range st.ProtectedUsers(cfg) {
		sids = append(sids, u.SID)
		planted := map[string]bool{}
		for id, b := range st.Baits {
			if b != nil && b.Status != "retired" && st.OwnerOf(b, cfg.User).SID == u.SID {
				planted[config.CatalogBaitID(id)] = true
			}
		}
		for _, s := range baits.RealStores(u, planted) {
			if s.Kind != baits.StoreBrowser || s.Root == "" {
				continue
			}
			name := extwatch.BrowserName(s.Name)
			roots = append(roots, extwatch.Root{Browser: name, Dir: s.Root, Account: u.Name})
			if v := extwatch.VendorOf(s.Root, u.LocalAppData, u.RoamingAppData); v != "" {
				vendors = append(vendors, extwatch.Vendor{Browser: name, Key: v})
			}
		}
	}
	return roots, vendors, sids
}

// baitFolders says whether a folder holds a bait, is inside one Decoyline
// made for its baits, or holds one: such a folder (a fake browser profile
// next to the real ones) is never opened by the extension scan.
func baitFolders(st *config.State) func(dir string) bool {
	var marks []string
	for _, b := range st.Baits {
		if b == nil {
			continue
		}
		for _, f := range b.Files {
			marks = append(marks, f.Path)
		}
		marks = append(marks, b.CreatedDirs...)
	}
	return func(dir string) bool {
		for _, m := range marks {
			if m != "" && (paths.Same(m, dir) || paths.Under(m, dir) || paths.Under(dir, m)) {
				return true
			}
		}
		return false
	}
}

// extensionAlert raises the alert about one extension. known: the scan
// had a list from before (so this one is new since), not the first scan.
func (s *server) extensionAlert(it extwatch.Item, known bool) {
	var title string
	switch it.Tier {
	case config.TierCritical:
		title = "Suspicious browser extension: "
	case config.TierWarn:
		title = "Browser extension to check: "
	default:
		title = "New browser extension: "
	}
	title += it.Label() + " in " + it.Browser
	where := it.Browser
	switch it.Profile {
	case "policy", "registry":
		where += ", added through the registry"
	default:
		if it.Profile != "" {
			where += ", profile " + it.Profile
		}
		if it.Account != "" {
			where += ", " + it.Account + "'s account"
		}
	}
	summary := it.Label()
	if it.Name != "" {
		summary += " (" + it.ID + ")"
	}
	if it.Version != "" {
		summary += ", version " + it.Version
	}
	summary += ", in " + where + "."
	if !known {
		summary += " It was already there when Decoyline first looked at your browsers."
	}
	reasons := append(append([]string{}, it.Reasons...), "To remove it: "+it.Remove)
	s.eng.SystemAlertWith(alerts.KindExtension, it.Tier, title, strings.TrimSpace(summary), nil, func(a *alerts.Alert) {
		a.Verdict.Reasons = reasons
	})
}
