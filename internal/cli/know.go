package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"decoyline/internal/config"
	"decoyline/internal/install"
	"decoyline/internal/ui"
)

// knowCmd is `aba know`: the lasting states the person told Decoyline they know
// about (Windows Defender off on purpose), which are then quiet facts
// instead of "Needs a look" until they change (config/known.go). The
// app's "I know, it's on purpose" and Settings' "Tell me again".
func knowCmd() *cobra.Command {
	var again bool
	c := &cobra.Command{
		Use:   "know [<key> <state>]",
		Short: "Things you told Decoyline you know about (\"I know, it's on purpose\")",
		Long: "Some things Decoyline points out are a choice, not a fault (Windows Defender switched off on purpose, another program using a port a trap wanted). " +
			"`aba know <key> <state>` says you know about one, exactly as it is now: Decoyline stops pointing it out, and speaks again as soon as it changes. " +
			"`aba know --again <key>` takes that back.",
		Args: cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return listKnown()
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			key := args[0]
			if again {
				if len(args) != 1 || !config.ValidKnown(key, "x") {
					return exitf("say which one: `aba know --again <key>` (`aba know` lists them)")
				}
				found := false
				if err := config.UpdateState(func(st *config.State) error {
					found = st.Unknow(key)
					return nil
				}); err != nil {
					return err
				}
				if !found {
					fmt.Println(ui.Good.Render(ui.IconOK) + " nothing to take back: Decoyline wasn't keeping quiet about " + key)
					return nil
				}
				fmt.Println(ui.Good.Render(ui.IconOK) + " Decoyline will point it out again while it's the case")
				return install.Reload()
			}
			if len(args) != 2 || !config.ValidKnown(key, args[1]) {
				return exitf("say which one and what it is now: `aba know <key> <state>` (`aba know` lists them)")
			}
			ok := false
			if err := config.UpdateState(func(st *config.State) error {
				ok = st.Know(key, args[1], time.Now())
				return nil
			}); err != nil {
				return err
			}
			if !ok {
				return exitf("that isn't the case any more (it changed, or was put right): nothing to keep quiet about")
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " Decoyline won't point it out again while it stays as it is; if it changes, Decoyline tells you")
			return install.Reload()
		},
	}
	c.Flags().BoolVar(&again, "again", false, "take back an \"I know\": Decoyline points it out again")
	return c
}

// listKnown prints what Decoyline keeps quiet about, and what it could.
func listKnown() error {
	st, err := config.LoadState()
	if err != nil {
		return err
	}
	list := st.KnownList()
	setDetails(list)
	open := 0
	for _, h := range st.Health {
		if h.Key != "" && h.Bad() {
			if open == 0 {
				fmt.Println("Pointed out now (`aba know <key> <state>` if it's on purpose):")
			}
			open++
			fmt.Printf("  %s %s %s: %s\n", ui.Warn.Render("!"), h.Key, h.State, h.Name+": "+h.Detail)
		}
	}
	if len(list) == 0 {
		if open == 0 {
			fmt.Println(ui.Good.Render(ui.IconOK) + " nothing you told Decoyline you know about")
		}
		return nil
	}
	fmt.Println("You told Decoyline you know about (`aba know --again <key>` to hear about it again):")
	for _, k := range list {
		fmt.Printf("  %s %s %s: %s (since %s)\n", ui.Dim.Render("·"), k.Key, k.State, k.Name+": "+k.Detail, k.Since.Local().Format("Jan 2 15:04"))
	}
	return nil
}
