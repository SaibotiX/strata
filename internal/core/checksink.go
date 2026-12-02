package core

import (
	"sync"

	"github.com/SaibotiX/strata/internal/engine"
	"github.com/SaibotiX/strata/sdk"
)

// checkSink collects what a network reports while its settings are checked. Sightings make
// no sense there and are ignored.
type checkSink struct {
	mu     sync.Mutex
	closed bool
	view   *CheckView
	names  map[string]string
}

func (k *checkSink) close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.closed = true
}

func (k *checkSink) Trace(line string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.closed && len(k.view.Trace) < engine.MaxTraceLines {
		k.view.Trace = append(k.view.Trace, line)
	}
}

func (k *checkSink) Failed(source string, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed || err == nil {
		return
	}
	name := source
	if n, ok := k.names[source]; ok {
		name = n
	}
	k.view.Sources = append(k.view.Sources, engine.Source{Source: source, SourceName: name,
		Outcome: engine.Failed, Reason: sdk.ReasonOf(err), Message: err.Error()})
}

func (k *checkSink) Found(sdk.Sighting)  {}
func (k *checkSink) Gone(string, string) {}
func (k *checkSink) Nothing(string)      {}
