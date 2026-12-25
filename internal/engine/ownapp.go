package engine

import (
	"decoyline/internal/classify"
	"decoyline/internal/provenance"
)

// ownApp is classify's OwnApp: image (checked as sig) is an app in its own
// right, whose reads count under itself (lineageOf). A var: tests (its look
// at the system's desktop entries, app bundles or program files).
var ownApp = func(cls *classify.Classifier, image string, sig provenance.Result) bool {
	return cls.OwnApp(image, sig)
}
