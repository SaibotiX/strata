package core

import (
	"context"
	"fmt"
	"time"
)

// tickEvery is how often the scheduler looks for a file that is due.
const tickEvery = time.Minute

// Run does strata's work in the background until ctx ends. First it gives the files of the
// library the names they lack (Complete). Then it re-surveys them: one file at a time, the
// one that waited longest first, each no more often than the configured rhythm.
func (c *Core) Run(ctx context.Context) {
	if _, err := c.Complete(ctx); err != nil && ctx.Err() == nil {
		c.problem(fmt.Errorf("giving the files of the library the names they lack: %w", err))
	}
	ticker := time.NewTicker(tickEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := c.Tick(ctx); err != nil && ctx.Err() == nil {
				c.problem(err)
			}
		}
	}
}

// Tick does one step of the scheduler: if a library file is due, it is surveyed on the
// networks that allow being asked unattended, and Tick returns its id once that survey has
// ended. It returns "" when nothing was due.
func (c *Core) Tick(ctx context.Context) (string, error) {
	days := c.store.Config().Recheck()
	if days <= 0 {
		return "", nil
	}
	every := time.Duration(days) * 24 * time.Hour
	now := c.now()
	due, err := c.ledger.Due(now, every, dueBatch)
	if err != nil {
		return "", err
	}
	// A survey in which no network could be asked books nothing, so the ledger still
	// lists its file as due. Remembering what was tried keeps one such file from being
	// picked at every tick while the others wait behind it.
	c.mu.Lock()
	next := ""
	for _, id := range due {
		if tried, ok := c.tried[id]; !ok || now.Sub(tried) >= every {
			next = id
			c.tried[id] = now
			break
		}
	}
	c.mu.Unlock()
	if next == "" {
		return "", nil
	}
	survey, err := c.locate(next, true, true)
	if err != nil {
		return "", err
	}
	select {
	case <-survey.Settled():
		return next, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// dueBatch is how many due files a tick looks at to find one it has not just tried.
const dueBatch = 50
