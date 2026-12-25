package config

import "decoyline/internal/plainerr"

func init() { plainerr.Recognize(plainerr.Is(plainerr.NotInstalled, ErrNotInstalled)) }
