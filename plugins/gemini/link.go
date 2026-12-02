package gemini

// Asking the holder of one address whether something is there: the user's gemini: links,
// the copies strata knows, and what a capsule lists under a file's name. The address is
// requested, the status line read and the connection closed. Gemini has no request that
// asks for less: the status line is all it says about a file before the file itself, with
// no size, no date and no hash.

import (
	"errors"
	"fmt"
	"sync"
)

// state is what the holder of an address said.
type state int

const (
	failed state = iota // it could not be asked, or its answer is neither a yes nor a no
	there               // 2x: it began to send what is at the address
	gone                // 51 "not found" or 52 "gone": the holder's "no"
)

// verdict is the outcome of asking about one address.
type verdict struct {
	state  state
	holder string // who answered: the server the last redirect led to
	err    error  // why, where the state is failed
}

// looked is one address asked about in a call, so that a second question about it in the
// same call (a link and a capsule that lists it) costs its server no second request.
type looked struct {
	once sync.Once
	v    verdict
}

// look asks the holder of a what is there, once in a call.
func (c *call) look(a address) verdict {
	c.mu.Lock()
	l := c.looks[a.String()]
	if l == nil {
		l = &looked{}
		c.looks[a.String()] = l
	}
	c.mu.Unlock()
	l.once.Do(func() {
		l.v = verdict{err: errors.New("the gemini plugin broke while asking: a fault in the plugin, not in what was asked")}
		l.v = c.judge(a)
	})
	return l.v
}

// judge asks and reads the answer. Only 51 and 52 are a "no": every other refusal says
// something else than that nothing is there (a form, a certificate that is wanted, a
// server that is busy or broken), and is a failure in words.
func (c *call) judge(a address) verdict {
	r, _, from, err := c.ask(a, false)
	switch {
	case err != nil:
		return verdict{err: err}
	case r.kind() == 2:
		return verdict{state: there, holder: from.t.name()}
	case r.status == statusNotFound || r.status == statusGone:
		return verdict{state: gone, holder: from.t.name()}
	}
	return verdict{err: fmt.Errorf("%s %s", from.t.name(), r.refusal())}
}
