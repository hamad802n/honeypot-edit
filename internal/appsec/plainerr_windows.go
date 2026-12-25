package appsec

import "decoyline/internal/plainerr"

func init() { plainerr.Recognize(plainerr.Is(plainerr.ServiceDown, ErrNoService)) }
