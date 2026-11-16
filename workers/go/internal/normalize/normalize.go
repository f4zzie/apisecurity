// Package normalize bulk-normalises URLs with the same rules as the Python engine.
package normalize

import (
	"apisec/workers/internal/contracts"
	"apisec/workers/internal/scope"
)

func Run(em *contracts.Emitter, targets []string) {
	for _, t := range targets {
		u, err := scope.NormalizeURL(t)
		ok := err == nil
		ev := contracts.Event{Type: "normalize_result", Input: t, OK: &ok}
		if ok {
			ev.Canonical = u.CanonicalWithQuery()
		} else {
			ev.Error = err.Error()
		}
		em.Emit(ev)
	}
}
