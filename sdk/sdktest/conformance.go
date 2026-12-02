package sdktest

import (
	"context"
	"errors"
	"testing"

	"github.com/SaibotiX/strata/sdk"
)

// CheckPlugin runs the checks every plugin must pass before it is worth testing further:
// its manifest and what its namers declare are valid, each namer passes CheckNamer, opening
// it contacts nobody, opens no socket, waits for nothing, draws no random bytes and touches nothing it kept,
// and it declines
// exactly the kinds of question its manifest says it cannot answer. A network that checks
// links is asked about a file, also where its manifest lists nothing to locate by: it is
// handed one link of each kind it lists, which is no link of that network's but one colon
// and a letter.
func CheckPlugin(t testing.TB, p sdk.Plugin) {
	t.Helper()
	if err := p.Validate(); err != nil {
		t.Errorf("the plugin is not valid:\n%v", err)
	}
	if p.Open == nil {
		t.FailNow()
	}
	for _, n := range p.Namers {
		CheckNamer(t, n)
	}
	host := NewHost(t, p.Manifest)
	network, err := p.Open(host)
	if err != nil {
		t.Fatalf("Open with empty settings failed: %v", err)
	}
	if len(host.Requests()) > 0 {
		t.Errorf("Open must not contact anyone, but it fetched %s", host.Requests()[0].URL)
	}
	if host.openedSocket() {
		t.Errorf("Open must not open a socket for packets: a socket belongs to one call, which opens and closes it")
	}
	if host.touchedState() {
		t.Errorf("Open must neither load nor store: linked it runs once, as a file at every call, so " +
			"what it read would be old in one and fresh in the other; load in the call that needs it")
	}
	if len(host.Waits()) > 0 {
		t.Errorf("Open must not wait: nobody was asked yet, and nothing is there to wait for")
	}
	if host.drew() {
		t.Errorf("Open must not draw random bytes: linked it runs once and they would last until " +
			"strata stops, as a file it runs at every call; draw them in the call that needs them")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // a cancelled context: the plugin may fail, but it must not hang or contact anyone
	searchErr := network.Search(ctx, sdk.Query{Text: "x"}, &Sink{})
	switch declines := errors.Is(searchErr, sdk.ErrUnsupported); {
	case !p.Manifest.Search && !declines:
		t.Errorf("the manifest says the network cannot be searched, but Search returned %v", searchErr)
	case p.Manifest.Search && declines:
		t.Errorf("the manifest says the network can be searched, but Search is not written")
	}
	asked := sdk.File{Size: 1, Label: "x"}
	for _, scheme := range p.Manifest.Locate {
		if scheme != sdk.Label {
			asked.Names = append(asked.Names, sdk.Name{Scheme: scheme, Value: "00"})
		}
	}
	for _, scheme := range p.Manifest.Leads {
		asked.Known = append(asked.Known, sdk.Sighting{Locator: scheme + ":x"})
	}
	locateErr := network.Locate(ctx, asked, &Sink{})
	switch declines, asks := errors.Is(locateErr, sdk.ErrUnsupported), len(p.Manifest.Locate)+len(p.Manifest.Leads) > 0; {
	case !asks && !declines:
		t.Errorf("the manifest lists nothing to locate by and no kind of link, but Locate returned %v", locateErr)
	case asks && declines && len(p.Manifest.Locate) == 0:
		t.Errorf("the manifest lists links the network can check, but Locate is not written")
	case asks && declines:
		t.Errorf("the manifest lists what the network can be asked by, but Locate is not written")
	}
	if err := network.Close(); err != nil {
		t.Errorf("Close failed: %v", err)
	}
}
