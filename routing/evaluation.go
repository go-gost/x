package routing

import (
	"context"
	"fmt"

	"github.com/go-gost/core/routing"
	"github.com/go-gost/x/registry"
)

// BypassEvaluation evaluates a strict group's rules for one request. Each
// named bypass is consulted once, so a reload cannot cause both the positive
// and negative rules for the same name to match. A nil receiver preserves
// ordinary matcher semantics.
type BypassEvaluation struct {
	results map[string]bool
	err     error
}

func (e *BypassEvaluation) Match(m routing.Matcher, req *routing.Request) (bool, error) {
	if compiled, ok := m.(*matcher); ok && e != nil && compiled != nil {
		matched := compiled.tree.match(req, e)
		return matched && e.err == nil, e.err
	}
	return m.Match(req), nil
}

func (e *BypassEvaluation) lookup(name, host string) bool {
	if hit, ok := e.results[name]; ok {
		return hit
	}
	bp := registry.LookupBypass(name)
	if bp == nil {
		e.err = fmt.Errorf("unresolved bypass %q", name)
		return false
	}
	if v, ok := bp.(interface{ Ready() bool }); ok && !v.Ready() {
		e.err = fmt.Errorf("bypass %q has no initial snapshot", name)
		return false
	}
	if e.results == nil {
		e.results = make(map[string]bool)
	}
	hit := !bp.Contains(context.Background(), "tcp", host)
	e.results[name] = hit
	return hit
}
