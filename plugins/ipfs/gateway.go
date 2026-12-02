package ipfs

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// A gateway serves IPFS content over HTTP. It can be asked whether it holds a block
// already, without making it fetch anything (specs.ipfs.tech, the path and
// trustless gateway specifications):
//
//	HEAD <address>/ipfs/<cid>?format=raw
//	     Cache-Control: only-if-cached     "disable IPFS data transfer"
//	     Accept: application/vnd.ipld.raw  the block itself, which every gateway offers
//	200  it holds the block. The reference gateway (Boxo) says so with the status alone;
//	     others add Content-Type: application/vnd.ipld.raw and the block's Content-Length
//	412  it does not hold the block and, as asked, did not go looking
//	404  the block is "not available in the gateway's storage"
//	410, 451  it blocks the content: a refusal, which says nothing about holding
//	403  it refuses: what a gateway says that serves only what one account keeps (Pinata's)
//	HEAD <address>/ipfs/bafkqaaa?format=raw   the probe every gateway should answer with 200
//
// The answer is about the one block the CID names. For a raw block that is the whole
// content, and so it is for a file that was wrapped into one block. For the root of a tree
// it is the root alone, the list of the blocks below. The specification means the question
// for exactly this use, "to disable IPFS data transfer and inexpensively probe if the
// gateway has the data cached", and lets a gateway answer for the root: "A good rule of
// thumb is to at the minimum test if the root block is in the local cache" (path gateway),
// "SHOULD return HTTP 412 if the root block is not immediately available" (trustless
// gateway). So a gateway may answer 200 for the root of a file whose other blocks it does
// not hold, and the same to HEAD for the file itself and for the whole tree as a CAR. No
// question that fetches nothing tells more. So a gateway's yes says
// what a router's list says, "has the first block", and it is stated the same way: the copy
// has the names its id asserts, and the trace says what was not asked.
// A block cannot be asked for by a path, so links with a path are not put to gateways.
// Many public gateways answer a path address with a redirect to a host name of the CID's
// own, which a row's permission does not cover: such a redirect is reported as the row's
// failure.
//
// A no is about one block too. The same bytes have another id under every other way of
// cutting them, and a gateway takes any: one that holds none of the ids it was asked about
// has not said that it holds no copy of the file. Its no ends a copy it showed before
// (Gone) and is never reported as "holds nothing" (Sink.Nothing).
//
// A 200 with nothing about the block is also what a web server says that answers every
// address alike. Such a yes is believed only from a server that says no to a block nothing
// can have (discerns): a copy "found by its own name" must not rest on a mistyped address.
var gatewayKind = sdk.SourceKind{
	Kind: "gateway",
	Name: "Gateway",
	Summary: "A web server that serves IPFS content; strata asks only whether it holds a block already. " +
		"For a file that was cut into several blocks that is its first block, the list of the others: a gateway " +
		"that has it counts as a holder of your file, as everywhere on IPFS, and is not asked for the rest, " +
		"which would be a download. None is built in: an IPFS node of your own answers for " +
		"what it stores, a public gateway only for what it happens to have at hand. The gateway Pinata gives an " +
		"account refuses the question: add the account itself instead. A gateway that is on is also asked in " +
		"the background.",
	Fields: []sdk.Field{{
		Key: "address", Label: "Address", Kind: sdk.Text, Required: true,
		Help: "The web address of a gateway; the one of an IPFS node on this computer is usually http://127.0.0.1:8080.",
	}},
	// No default row: a public gateway answers this question only for what one of its
	// machines happens to have at hand, not for what it keeps.
}

// gatewayEndpoint reads the address of a gateway row, with or without "/ipfs" at its end.
func gatewayEndpoint(row sdk.Source) (endpoint, error) {
	e, err := parseEndpoint(row.Values["address"])
	if err != nil {
		return endpoint{}, err
	}
	e.base.Path = strings.TrimSuffix(e.base.Path, "/ipfs")
	return e.described(), nil
}

const rawBlock = "application/vnd.ipld.raw"

// held is a gateway's answer about one block.
type held struct {
	yes  bool
	size int64 // of the block; -1 when the gateway did not say
	// bare marks a yes that is a status and nothing else: what a gateway says, and what
	// any web server might say to any address.
	bare bool
}

// holds asks a gateway whether it holds the block a CID names, without making it fetch.
func (n *network) holds(ctx context.Context, out sdk.Sink, e endpoint, id cid) (held, error) {
	target, shown := e.under("/ipfs/"+id.String(), url.Values{"format": {"raw"}})
	r, err := n.send(ctx, out, e, "HEAD", target, shown+" (only if it holds the block already)",
		map[string]string{"Accept": rawBlock, "Cache-Control": "only-if-cached"})
	if err != nil {
		return held{}, err
	}
	switch r.status {
	case 200:
		kind, _, _ := strings.Cut(r.header.Get("Content-Type"), ";")
		switch kind = strings.TrimSpace(kind); {
		case kind == "":
			sdk.Tracef(out, "< %s: 200, it holds the block", e.host)
			return held{yes: true, size: -1, bare: true}, nil
		case !strings.EqualFold(kind, rawBlock):
			// Something else than the block that was asked for: a web page, most likely.
			sdk.Tracef(out, "< %s: 200, but not with a block as an IPFS gateway answers", e.host)
			return held{}, fmt.Errorf("%s answered, but not as an IPFS gateway does: the address may not be that of a gateway", e.host)
		}
		size, err := strconv.ParseInt(r.header.Get("Content-Length"), 10, 64)
		if err != nil || size < 0 {
			sdk.Tracef(out, "< %s: 200, it holds the block", e.host)
			return held{yes: true, size: -1}, nil
		}
		sdk.Tracef(out, "< %s: 200, it holds the block, %d bytes", e.host, size)
		return held{yes: true, size: size}, nil
	case 404, 412:
		sdk.Tracef(out, "< %s: %d, it does not hold the block", e.host, r.status)
		return held{}, nil
	case 403:
		// No "no": a refusal says nothing about holding. A gateway that serves only what
		// its pinning account keeps refuses every other id, the probe among them. Such a
		// gateway is no row to ask; the pinning service is (pinata.go).
		return held{}, fmt.Errorf("%w; a gateway that serves only what an account at a pinning service keeps "+
			"answers so, and cannot be asked this way: add the account itself instead, as a Pinata account", n.refusal(out, e, r))
	}
	return held{}, n.refusal(out, e, r)
}

// discerns asks a gateway about a block nothing can have, after it said yes with a status
// alone. A gateway says no; a server that says yes again answers every address alike, and
// that is the error returned.
func (n *network) discerns(ctx context.Context, out sdk.Sink, e endpoint) error {
	sdk.Tracef(out, "%s said yes without a word about the block, as a gateway does and as any web server might: "+
		"it is asked about a block nothing can have.", e.host)
	answer, err := n.holds(ctx, out, e, nobodys)
	if err != nil {
		return err
	}
	if answer.yes {
		return fmt.Errorf("%s says it holds a block nothing can have: it answers every address alike, "+
			"so the address of the row may not be that of a gateway", e.host)
	}
	return nil
}

// askGateway puts every question to one gateway row. It returns an error when the row
// could not be asked.
func (n *network) askGateway(ctx context.Context, out sdk.Sink, row sdk.Source, questions []question) error {
	e, err := gatewayEndpoint(row)
	if err != nil {
		return err
	}
	asked, found, lists, skipped := 0, 0, 0, 0
	discerning := false // whether it said no to a block nothing can have
	gone := false       // whether a copy it showed before was reported gone
	for _, q := range questions {
		if q.path != "" {
			skipped++
			continue
		}
		asked++
		answer, err := n.holds(ctx, out, e, q.id)
		if err != nil {
			return err
		}
		if !answer.yes {
			if q.known != nil {
				out.Gone(row.ID, q.locator())
				gone = true
			}
			continue
		}
		if answer.bare && !discerning {
			if err := n.discerns(ctx, out, e); err != nil {
				return err
			}
			discerning = true
		}
		found++
		if !q.oneBlock() {
			lists++ // a block that may list others
		}
		s := q.sighting(row.ID)
		s.Holder, s.Copies = e.host, 1
		if q.id.codec == codecRaw && answer.size >= 0 {
			s.Size = answer.size // a raw block is the content itself
		}
		out.Found(s)
	}
	if lists > 0 {
		sdk.Tracef(out, "%s has the first block under %d %s. Content that was cut into several blocks is named by its "+
			"first, which lists the others. Whoever has that block is taken to have the content, here as everywhere on "+
			"IPFS; whether the others are there too was not asked, because that cannot be asked without fetching them.",
			name(row), lists, plural(lists, "content id", "content ids"))
	}
	if skipped > 0 {
		sdk.Tracef(out, "%s is not asked about %d %s with a path: a gateway can be asked this way about a whole content id only.",
			name(row), skipped, plural(skipped, "link", "links"))
	}
	if asked > 0 && found == 0 {
		// Not "holds no copy" (Sink.Nothing): the same bytes have other ids than these.
		sdk.Tracef(out, "%s %s. It may still hold the file under another: the same bytes get another id with every other "+
			"way of cutting them into blocks.", name(row), plural(asked, "does not hold the one content id it was asked about",
			fmt.Sprintf("holds none of the %d content ids it was asked about", asked)))
		if !gone {
			sdk.Unsure(out, row.ID) // asked, and neither a copy nor a "no" about the file
		}
	}
	return nil
}

// probe is the CID the gateway specification sets aside for asking "are you a gateway?"
// (bafkqaaa): an empty block that is written into the id itself, so every gateway has it.
var probe = cid{codec: codecRaw, hash: hashPlain}

// checkGateway asks a gateway for the probe every gateway should answer.
func (n *network) checkGateway(ctx context.Context, out sdk.Sink, row sdk.Source) error {
	e, err := gatewayEndpoint(row)
	if err != nil {
		return err
	}
	answer, err := n.holds(ctx, out, e, probe)
	if err != nil {
		return err
	}
	if !answer.yes {
		return fmt.Errorf("%s does not have the empty block every IPFS gateway answers for: it cannot be asked what it holds", e.host)
	}
	if answer.bare {
		if err := n.discerns(ctx, out, e); err != nil {
			return err
		}
	}
	sdk.Tracef(out, "%s answers as a gateway.", name(row))
	return nil
}
