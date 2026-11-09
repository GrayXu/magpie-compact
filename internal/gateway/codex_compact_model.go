package gateway

import (
	"log"
	"net/http"

	"github.com/yetone/magpie/internal/provider"
)

// codexCompactTo is the model a Codex compaction that magpie makes (the
// session's model is one of magpie's, asked for the summary as a turn)
// goes on: the one set for Codex's compactions, "" to leave it on asked.
// A native compaction stays on the requested model; if routing fails over,
// its sealed context can still follow eligible Responses accounts and
// providers. Magpie's own plain-text summary can be moved to another model.
// The model set must be enabled, served by its exact id and allowed to
// the gateway key; when it isn't, the compaction goes on as asked and the
// log says why. nativeOf says whether a model compacts natively.
func codexCompactTo(r *http.Request, asked string, native bool, nativeOf func(string) bool) string {
	if native {
		return ""
	}
	to := provider.CodexCompactModel()
	if to == "" || to == asked {
		return ""
	}
	if nativeOf(to) {
		log.Printf("gateway: Codex's compaction stays on %s, not %s: %s compacts natively and cannot provide magpie's plain-text summary", asked, to, to)
		return ""
	}
	if why := compactRefused(r, to); why != "" {
		log.Printf("gateway: Codex's compaction stays on %s, not %s: %s", asked, to, why)
		return ""
	}
	return to
}
