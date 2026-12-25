package cli

import "decoyline/internal/plainerr"

func init() { plainerr.Recognize(plainerr.Is(plainerr.NotAdmin, errNeedsAdmin)) }
