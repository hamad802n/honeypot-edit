package cli

import (
	"strings"
	"testing"
	"time"

	"decoyline/internal/extwatch"
)

func TestExtensionsText(t *testing.T) {
	inv, _ := extwatch.Compare(nil, []extwatch.Extension{
		{Browser: "Chrome", Profile: "policy", ID: "dddddddddddddddddddddddddddddddd", Source: extwatch.SourcePolicy, Enabled: true,
			Where: `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist (value 1)`},
		{Browser: "Edge", Profile: "Default", Account: "alex", ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Name: "Grammar Helper", Source: extwatch.SourceStore, Enabled: true},
	}, time.Now())

	out := extensionsText(&inv, false, 100)
	for _, want := range []string{"dddddddddddddddddddddddddddddddd", "Forced on by a policy", "To remove it:", "ExtensionInstallForcelist", "1 more look ordinary", "aba extensions --all"} {
		if !strings.Contains(out, want) {
			t.Errorf("output doesn't say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Grammar Helper") {
		t.Errorf("an ordinary extension listed without --all:\n%s", out)
	}
	if all := extensionsText(&inv, true, 100); !strings.Contains(all, "Grammar Helper") || !strings.Contains(all, "edge://extensions") {
		t.Errorf("--all leaves out the ordinary one:\n%s", all)
	}

	quiet, _ := extwatch.Compare(nil, []extwatch.Extension{{Browser: "Chrome", Profile: "Default", ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Source: extwatch.SourceStore, Enabled: true}}, time.Now())
	if out := extensionsText(&quiet, false, 100); !strings.Contains(out, "No extension needs a look") {
		t.Errorf("nothing to check, but it doesn't say so:\n%s", out)
	}
}
