package cli

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"decoyline/internal/config"
	"decoyline/internal/extwatch"
	"decoyline/internal/ui"
)

// extensionsCmd shows the browser extensions the service found at its last
// look (package extwatch). It reads the service's list: the command line
// never opens a browser's files itself (fake profiles sit next to the real
// ones, and only the service may come near a bait).
func extensionsCmd() *cobra.Command {
	var all bool
	c := &cobra.Command{
		Use:   "extensions",
		Short: "Browser extensions on this PC, and which need a look",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			inv := extwatch.LoadInventory(extwatch.File())
			if inv == nil {
				fmt.Println(ui.Dim.Render("No list yet: Decoyline's service looks at your browsers' extensions a minute or so after it starts, then every 2 minutes."))
				return nil
			}
			setDetails(inv)
			fmt.Print(extensionsText(inv, all, ui.Width()))
			return nil
		},
	}
	c.Flags().BoolVar(&all, "all", false, "also list the extensions that look ordinary")
	return c
}

// extensionsText is what `aba extensions` prints: the extensions to check
// first (critical, then warn), and the ordinary ones with --all or a count.
func extensionsText(inv *extwatch.Inventory, all bool, width int) string {
	var b strings.Builder
	w := width - 2
	if w < 40 {
		w = 40
	}
	wrap := func(s string, indent int) string {
		return lipgloss.NewStyle().PaddingLeft(indent).Width(w).Render(s)
	}
	b.WriteString(ui.Dim.Render("Last looked: "+inv.Scanned.Local().Format("Mon Jan 2 2006, 15:04")) + "\n")
	ordinary := 0
	shown := 0
	for _, it := range inv.Items {
		if it.Tier == config.TierInfo && !all {
			ordinary++
			continue
		}
		shown++
		where := it.Browser
		if it.Profile != "" {
			where += " · " + it.Profile
		}
		if it.Account != "" && it.Profile != "policy" && it.Profile != "registry" {
			where += " · " + it.Account
		}
		b.WriteString("\n" + ui.TierBadge(it.Tier) + " " + ui.Bold.Render(it.Label()) + "  " + ui.Dim.Render(where) + "\n")
		if it.Name != "" {
			b.WriteString(wrap(ui.Fainter.Render(it.ID), 2) + "\n")
		}
		for _, r := range it.Reasons {
			b.WriteString(wrap(r, 2) + "\n")
		}
		b.WriteString(wrap(ui.Dim.Render("To remove it: "+it.Remove), 2) + "\n")
	}
	if shown == 0 {
		b.WriteString("\n" + ui.Good.Render("No extension needs a look.") + "\n")
	}
	if ordinary > 0 {
		b.WriteString("\n" + ui.Hint(fmt.Sprintf("%d more look ordinary (installed from the store, nothing risky):", ordinary), "aba extensions --all") + "\n")
	}
	return b.String()
}
