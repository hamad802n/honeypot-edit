package eswatch

import "decoyline/internal/plainerr"

func init() { plainerr.Recognize(plainerr.Is(plainerr.FullDiskAccess, ErrNoAccess)) }
