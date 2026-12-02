package sdktest

import (
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

// Sink records everything a plugin reports. It is safe for concurrent use; read the fields
// after the plugin's method returned.
type Sink struct {
	mu        sync.Mutex
	Traces    []string
	Sightings []sdk.Sighting
	Gones     []Gone
	Nothings  []string // sources that reported holding nothing
	Unsures   []string // sources whose search ended without a copy and without a "no"
	Failures  []Failure
}

// Gone is one Sink.Gone report.
type Gone struct{ Source, Locator string }

// Failure is one Sink.Failed report.
type Failure struct {
	Source string
	Err    error
}

func (s *Sink) Trace(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Traces = append(s.Traces, line)
}

func (s *Sink) Found(sighting sdk.Sighting) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Sightings = append(s.Sightings, sighting)
}

func (s *Sink) Gone(source, locator string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Gones = append(s.Gones, Gone{source, locator})
}

func (s *Sink) Nothing(source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Nothings = append(s.Nothings, source)
}

// Unsure takes what sdk.Unsure reports.
func (s *Sink) Unsure(source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Unsures = append(s.Unsures, source)
}

func (s *Sink) Failed(source string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Failures = append(s.Failures, Failure{source, err})
}
