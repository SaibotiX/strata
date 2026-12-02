package main

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/SaibotiX/strata/internal/core"
	"github.com/SaibotiX/strata/internal/engine"
	"github.com/SaibotiX/strata/sdk"
)

func (a app) networks() error {
	c, err := a.core()
	if err != nil {
		return err
	}
	defer c.Close()
	list := c.Networks()
	if len(list) == 0 {
		fmt.Fprintln(a.stdout, "No networks are installed.")
		return nil
	}
	for i := len(list) - 1; i >= 0; i-- { // newest first, as the layers lie
		n := list[i]
		state := "ready"
		switch {
		case n.Off:
			state = "off"
		case !n.Ready:
			state = "needs setup: " + n.Missing
		}
		fmt.Fprintf(a.stdout, "%d  %-18s %s\n", n.Manifest.Born, n.Manifest.Name, state)
	}
	return nil
}

func (a app) passport(ctx context.Context, files []string) error {
	if len(files) != 1 {
		return fmt.Errorf("give one file, as in: strata passport song.flac")
	}
	c, err := a.core()
	if err != nil {
		return err
	}
	defer c.Close()
	f, err := os.Open(files[0])
	if err != nil {
		return fmt.Errorf("%s cannot be opened (%v)", files[0], unwrapPath(err))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", files[0])
	}
	p, err := c.Passport(ctx, f, info.Size(), info.Name())
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "%-13s %d bytes\n", "size", p.Size)
	for _, n := range c.NameViews(p.Names, p.Size, info.Name()) {
		if n.Profile == "" {
			fmt.Fprintf(a.stdout, "%-13s %s\n", n.Scheme, n.Value)
			continue
		}
		// A name that holds under a profile: the name as its network writes it where the
		// network's plugin says how, and what the file's page calls it. The profile's id is
		// for programs; a person is told what the settings are.
		written := n.Value
		if len(n.Forms) > 0 {
			written = n.Forms[0].Text
		}
		fmt.Fprintf(a.stdout, "%-13s %s  (%s)\n", n.Scheme, written, n.Label)
	}
	return nil
}

func unwrapPath(err error) error {
	if pe, ok := err.(*os.PathError); ok {
		return pe.Err
	}
	return err
}

func (a app) search(ctx context.Context, words string) error {
	c, err := a.core()
	if err != nil {
		return err
	}
	defer c.Close()
	survey, err := c.Search(words)
	if err != nil {
		return err
	}
	return a.report(ctx, c, survey, false)
}

func (a app) locate(ctx context.Context, files []string) error {
	if len(files) != 1 {
		return fmt.Errorf("give one file, as in: strata locate song.flac")
	}
	c, err := a.core()
	if err != nil {
		return err
	}
	defer c.Close()
	file, err := c.AddPath(ctx, files[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Following %s (%d bytes)\n\n", file.Label, file.Size)
	survey, err := c.Locate(file.ID, true)
	if err != nil {
		return err
	}
	return a.report(ctx, c, survey, true)
}

// report prints a survey as it happens.
func (a app) report(ctx context.Context, c *core.Core, survey *core.Survey, byBytes bool) error {
	names := map[string]string{}
	for _, n := range c.Networks() {
		names[n.Manifest.ID] = fmt.Sprintf("%s (%d)", n.Manifest.Name, n.Manifest.Born)
	}
	err := survey.Follow(ctx, 0, func(e engine.Event) error {
		name := names[e.Network]
		switch e.Kind {
		case engine.KindTrace:
			if a.trace {
				fmt.Fprintf(a.stdout, "    %s | %s\n", name, e.Trace)
			}
		case engine.KindSighting:
			s := e.Sighting
			line := s.Title
			if line == "" {
				line = s.Locator
			}
			if s.Match != "" {
				line = "[" + matchWords(s.Match) + "] " + line
			}
			fmt.Fprintf(a.stdout, "  %s: %s\n", name, line)
			if s.Title != "" {
				fmt.Fprintf(a.stdout, "      %s\n", s.Locator)
			}
			if facts := copyWords(*s); facts != "" {
				fmt.Fprintf(a.stdout, "      %s\n", facts)
			}
		case engine.KindGone:
			what := "no longer there"
			switch {
			case e.Gone.Never:
				what = "not there" // a link of the user's that never led to a copy
			case e.Gone.Proof == sdk.Hearsay:
				what = "no longer said to be there" // the statement went; no holder has spoken
			}
			fmt.Fprintf(a.stdout, "  %s: %s: %s\n", name, what, e.Gone.Locator)
		case engine.KindSource:
			fmt.Fprintf(a.stdout, "  %s: %s\n", name, sourceWords(*e.Source, byBytes))
		case engine.KindState:
			if e.State.Outcome != engine.Asking {
				fmt.Fprintf(a.stdout, "%s: %s\n", name, outcomeWords(*e.State, byBytes))
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	select {
	case <-survey.Settled():
	case <-ctx.Done():
	}
	return nil
}

// copyWords says of a copy what its line on a page says beside the verdict: whose word
// it is, how large the copy is and how many hold it. Without it two copies of one file
// that rest on different words, as one from a search and one from a table of nodes, read
// alike here.
func copyWords(s engine.Sighting) string {
	var facts []string
	if who := cmp.Or(s.Holder, s.SourceName); who != "" {
		facts = append(facts, who)
	}
	if s.Size > 0 {
		size := sizeWords(s.Size)
		if s.SizeApprox {
			size = "about " + size
		}
		facts = append(facts, size)
	}
	switch {
	case s.Copies == 1:
		facts = append(facts, "1 holder")
	case s.Copies > 1:
		facts = append(facts, fmt.Sprintf("%d holders", s.Copies))
	}
	return strings.Join(facts, " · ")
}

// sizeWords writes a size as the pages do: in thousands, with one digit below ten.
func sizeWords(n int64) string {
	units := []string{"bytes", "KB", "MB", "GB", "TB", "PB"}
	value, unit := float64(n), 0
	for value >= 1000 && unit < len(units)-1 {
		value /= 1000
		unit++
	}
	switch {
	case unit == 0:
		return fmt.Sprintf("%d bytes", n)
	case value < 10:
		return fmt.Sprintf("%.1f %s", value, units[unit])
	}
	return fmt.Sprintf("%.0f %s", value, units[unit])
}

// matchWords says how a copy relates to the file.
func matchWords(m engine.Match) string {
	switch m {
	case engine.Exact:
		return "the same bytes"
	case engine.Probable:
		return "probably the same"
	case engine.Said:
		return "said to be the same bytes"
	case engine.ByName:
		return "same name only"
	default:
		return "different bytes"
	}
}

// sourceWords says how one source of a network answered: that it holds nothing, or why it
// could not be asked. A source without a name is a link, a copy asked about at its own
// holder, or a network's one unnamed source: its failure says in its own words who could
// not be asked ("the link …"), so nothing is put before it.
func sourceWords(s engine.Source, byBytes bool) string {
	who := s.SourceName
	if who == "" && s.Outcome != engine.Nothing && s.Message != "" {
		if s.Reason == sdk.ReasonPaced {
			return "not asked again so soon: " + strings.TrimSuffix(s.Message, ".")
		}
		return "could not be asked: " + strings.TrimSuffix(s.Message, ".")
	}
	if who == "" {
		who = "one source"
	}
	switch {
	case s.Outcome == engine.Nothing && byBytes:
		return who + ": does not hold it"
	case s.Outcome == engine.Nothing:
		return who + ": no results"
	case s.Reason == sdk.ReasonPaced && s.Message != "":
		return who + ": not asked again so soon: " + strings.TrimSuffix(s.Message, ".")
	case s.Message != "":
		return who + ": could not be asked: " + strings.TrimSuffix(s.Message, ".")
	default:
		return who + ": could not be asked (" + string(s.Reason) + ")"
	}
}

func outcomeWords(s engine.State, byBytes bool) string {
	var text string
	switch s.Outcome {
	case engine.Found:
		text = fmt.Sprintf("%d found", s.Found)
	case engine.Nothing:
		text = "not here"
	case engine.Unsure:
		text = "no copy seen"
		if !byBytes {
			text = "no results"
		}
	case engine.Failed:
		text = "failed (" + string(s.Reason) + ")"
		if s.Reason == sdk.ReasonPaced { // nothing failed: strata keeps the network's own pace
			text = "not asked again so soon"
		}
	case engine.Skipped:
		text = "not asked (" + string(s.Reason) + ")"
	}
	if s.Message != "" {
		text += ": " + strings.TrimSuffix(s.Message, ".")
	}
	return text
}
