package extwatch

import (
	"encoding/json"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// hive is one registry root to look in, as alerts name it.
type hive struct {
	root   registry.Key
	prefix string // the key's path above the one looked in
	name   string // how an alert writes it
}

// systemSources is every extension a policy forces on one of vendors'
// browsers, or a registry entry adds to one: for the whole PC (HKLM) and for
// each person in sids whose registry hive is loaded (signed in).
func systemSources(vendors []Vendor, sids []string) []Extension {
	if len(vendors) == 0 {
		return nil
	}
	hives := []hive{{registry.LOCAL_MACHINE, "", `HKLM`}}
	seen := map[string]bool{}
	for _, sid := range sids {
		if sid != "" && !seen[sid] {
			seen[sid] = true
			hives = append(hives, hive{registry.USERS, sid + `\`, `HKU\` + sid})
		}
	}
	var out []Extension
	for _, h := range hives {
		for _, v := range uniqueVendors(vendors) {
			for _, key := range policyKeys(v.Key) {
				out = append(out, policyExtensions(h, v.Browser, key)...)
			}
			for _, key := range []string{`SOFTWARE\` + v.Key + `\Extensions`, `SOFTWARE\WOW6432Node\` + v.Key + `\Extensions`} {
				out = append(out, registryExtensions(h, v.Browser, key)...)
			}
		}
	}
	return out
}

func uniqueVendors(vs []Vendor) []Vendor {
	seen := map[string]bool{}
	var out []Vendor
	for _, v := range vs {
		k := strings.ToLower(v.Key)
		if v.Key == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, v)
	}
	return out
}

// policyKeys are where the policies of the browser at vendor key may be: its
// folder's path, and that without a "-Browser" at the end (one browser's
// policies drop the word its folder has).
func policyKeys(vendor string) []string {
	keys := []string{`SOFTWARE\Policies\` + vendor}
	if short := strings.TrimSuffix(vendor, "-Browser"); short != vendor {
		keys = append(keys, `SOFTWARE\Policies\`+short)
	}
	return keys
}

// policyExtensions reads what the policies at key force on browser:
// ExtensionInstallForcelist ("id;update URL" values), ExtensionSettings
// (JSON, installation_mode force_installed or normal_installed) and, for
// Firefox, Extensions\Install (URLs or files to install).
func policyExtensions(h hive, browserName, key string) []Extension {
	var out []Extension
	add := func(id, where string) {
		out = append(out, Extension{Browser: browserName, Profile: "policy", ID: id, Source: SourcePolicy,
			Where: h.name + `\` + where, Enabled: true})
	}
	for _, v := range values(h, key+`\ExtensionInstallForcelist`) {
		id, _, _ := strings.Cut(strings.TrimSpace(v.data), ";")
		if id != "" {
			add(id, key+`\ExtensionInstallForcelist (value `+v.name+`)`)
		}
	}
	for _, v := range values(h, key+`\Extensions\Install`) {
		if d := strings.TrimSpace(v.data); d != "" {
			add(d, key+`\Extensions\Install (value `+v.name+`)`)
		}
	}
	if k, err := registry.OpenKey(h.root, h.prefix+key, registry.QUERY_VALUE); err == nil {
		s, _, err := k.GetStringValue("ExtensionSettings")
		k.Close()
		if err == nil {
			var settings map[string]struct {
				Mode string `json:"installation_mode"`
			}
			if json.Unmarshal([]byte(s), &settings) == nil {
				for id, st := range settings {
					if id != "*" && (st.Mode == "force_installed" || st.Mode == "normal_installed") {
						add(id, key+` (ExtensionSettings: `+st.Mode+`)`)
					}
				}
			}
		}
	}
	return out
}

// registryExtensions reads the extensions a registry entry at key adds to
// browserName: a Chromium browser has a subkey per extension ID, Firefox a
// value per add-on ID (an e-mail-like name or a {GUID}), its data the
// add-on's file or folder.
func registryExtensions(h hive, browserName, key string) []Extension {
	k, err := registry.OpenKey(h.root, h.prefix+key, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	var out []Extension
	add := func(id, where string) {
		out = append(out, Extension{Browser: browserName, Profile: "registry", ID: id, Source: SourceExternal,
			Where: h.name + `\` + where, Enabled: true})
	}
	subs, _ := k.ReadSubKeyNames(0)
	for _, id := range subs {
		if validID(strings.ToLower(id)) {
			add(strings.ToLower(id), key+`\`+id)
		}
	}
	names, _ := k.ReadValueNames(0)
	for _, n := range names {
		if strings.Contains(n, "@") || (strings.HasPrefix(n, "{") && strings.HasSuffix(n, "}")) {
			add(n, key+` (value `+n+`)`)
		}
	}
	return out
}

type regValue struct{ name, data string }

// values reads every string value of key in h (none when it isn't there).
func values(h hive, key string) []regValue {
	k, err := registry.OpenKey(h.root, h.prefix+key, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadValueNames(0)
	var out []regValue
	for _, n := range names {
		if s, _, err := k.GetStringValue(n); err == nil {
			out = append(out, regValue{n, s})
		}
	}
	return out
}
