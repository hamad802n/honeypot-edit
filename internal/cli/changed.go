package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"decoyline/internal/config"
	"decoyline/internal/install"
	"decoyline/internal/ui"
)

// ignoreChangedCmd is `aba ignore changed [undo|keep]`: Decoyline's settings
// changed without Decoyline (while its protected folder was open to other
// accounts: package dataguard, config/seal.go). Without an answer it shows
// what changed; undo puts the settings from before back, keep says the
// change was yours. The app's "Undo these changes" / "Keep them".
func ignoreChangedCmd() *cobra.Command {
	var confirm string
	command := &cobra.Command{
		Use:   "changed [undo|keep]",
		Short: "Settings changed without Decoyline (while its folder was open): see, undo or keep",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			c := config.PendingSettingsChange()
			setDetails(c)
			if c == nil || c.Empty() {
				if len(args) != 0 {
					return config.ErrReviewChanged
				}
				fmt.Println(ui.Good.Render(ui.IconOK) + " Decoyline's settings are as Decoyline last saved them (nothing waits for an answer)")
				return nil
			}
			if c.Review == "" {
				return config.ErrReviewChanged
			}
			if len(args) == 0 {
				fmt.Println(ui.Warn.Render("!") + " Decoyline's settings were changed by something other than Decoyline:")
				for _, l := range c.TrustedAdded {
					fmt.Println("  + trusted: " + l.ID + " " + l.Scope)
				}
				for _, l := range c.TrustedRemoved {
					fmt.Println("  - no longer trusted: " + l.ID + " " + l.Scope)
				}
				for _, v := range c.Values {
					fmt.Printf("  ~ %q %s → %s\n", v.Name, v.Before, v.Current)
				}
				if c.Unreadable {
					fmt.Println("Unreadable settings. Only Undo is available.")
				}
				fmt.Println("  aba ignore changed undo --confirm " + c.Review)
				if !c.Unreadable {
					fmt.Println("  aba ignore changed keep --confirm " + c.Review)
				}
				return nil
			}
			if err := config.ResolveSettingsChange(confirm, args[0]); err != nil {
				return err
			}
			if args[0] == "keep" {
				fmt.Println("Kept the reviewed settings.")
				return nil
			}
			fmt.Println("Restored the previous settings.")
			setDetails(map[string]bool{"saved": true})
			return install.Reload()
		},
	}
	command.Flags().StringVar(&confirm, "confirm", "", "digest from aba ignore changed")
	return command
}
