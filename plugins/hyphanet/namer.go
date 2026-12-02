package hyphanet

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// The namers. The key of a file follows from its bytes and from how a node inserts them:
// whether it compresses, how it cuts and links the blocks, under which file name. No
// program but a node computes that, so a namer hands the file to the user's node and asks
// for the key without an insert (ClientPut with GetCHKOnly=true). The plugin inserts
// nothing, ever: no ClientPut leaves it without that field.
//
// A profile is everything in the message that changes the key, written out and never left
// to what the node would choose:
//
//   - CompatibilityMode=COMPAT_1468: the format nodes write since build 1468 and what
//     current nodes mean by "the current one". Its name is in both profiles.
//   - DontCompress=false and Codecs=GZIP,BZIP2,LZMA_NEW: compression is tried as a node
//     tries it when nothing is said, which is how files are inserted.
//   - No Metadata.ContentType, ever.
//   - TargetFilename: left out for the key of the bytes alone (compat-1468), which is what
//     a program gets that sends bytes and says nothing; the file's name for the key under
//     that name (compat-1468-filename), which is what the node's own upload page makes
//     and a program that inserts a file from disk. The node then guesses a type from the
//     name's ending, and the key ends in a slash and the name.
//
// Two things the message cannot fix: the
// node's two settings for giving up on a compressor, and the compressors themselves.

const (
	// profilePlain names the key of the bytes alone, as build 1468 and later make it.
	profilePlain = "compat-1468"
	// profileNamed names the key of the bytes under the file's name, which is asked for
	// as key and name together: CHK@…,…,…/name.
	profileNamed = "compat-1468-filename"
	// namerPatience is how long the node is given for one key. The work grows with the
	// file's size and with how well it compresses: text is compressed with three
	// compressors one after the other, so a very large text file may get no key in time.
	// A file can be handed over twice in one question, once for each namer, and the
	// question follows: twice this and fetchPatience stay under the manifest's Patience.
	namerPatience = 4 * time.Minute
	// maxHandover is the largest file that is handed over. The node copies the file
	// before it works, to about twice its size for a while, and a file beyond this would
	// not be fetched inside the time a question has.
	maxHandover = 1 << 30
	// maxNameBytes bounds a file name that is sent. No usual file system has longer
	// ones, and the node hangs up on a field of more than 4096 bytes.
	maxNameBytes = 255
)

var namers = []sdk.Namer{
	{Scheme: schemeCHK, Profile: profilePlain, Label: "Hyphanet key of the bytes alone (CHK)", Ask: askPlain, Grant: grantKey, Text: numbersText},
	{Scheme: schemeCHK, Profile: profileNamed, Label: "Hyphanet key under the file's name (CHK)",
		UsesLabel: true, Ask: askNamed, Grant: grantKey, TextUnder: namedText},
}

// numbersText writes the key of the bytes alone as the node writes a key: CHK@…,…,…
func numbersText(n sdk.Name) string {
	return namedText(n, "")
}

// namedText writes a key as Locate asks for it: the numbers, and for the key under the
// file's name a slash and that name. Without the name such a key leads nowhere, so with
// a name that cannot stand behind a key nothing is written.
func namedText(n sdk.Name, label string) string {
	k, err := ownKey(n, label)
	if err != nil {
		return ""
	}
	return k.ask
}

// askPlain asks for the key of the bytes alone.
func askPlain(ctx context.Context, h sdk.Host, about sdk.Subject, bytes io.Reader, trace func(string)) ([]byte, error) {
	return askKey(ctx, h, about.Size, "", bytes, trace)
}

// askNamed asks for the key of the bytes under the file's name. A name that cannot stand
// in a line of a message, or in a key, is never sent: the file then has no such key.
func askNamed(ctx context.Context, h sdk.Host, about sdk.Subject, bytes io.Reader, trace func(string)) ([]byte, error) {
	if err := nameFits(about.Label); err != nil {
		return nil, fmt.Errorf("the file has no Hyphanet key under its name: %v", err)
	}
	return askKey(ctx, h, about.Size, about.Label, bytes, trace)
}

// askKey hands the file to the node and returns the key the node tells, as its 69 bytes:
// the key of the bytes alone, or with a name the key under that file name. Nothing of the
// file is traced but its size: not the key, and not the name.
func askKey(ctx context.Context, h sdk.Host, size int64, name string, bytes io.Reader, trace func(string)) ([]byte, error) {
	if size > maxHandover {
		return nil, fmt.Errorf("the file has %d bytes, and strata hands a node files of up to 1 GiB: the node needs time and about twice "+
			"the file's room on its disk for a key. Hyphanet can still be asked about a link you give the file", size)
	}
	s, err := connect(ctx, h, trace)
	if err != nil {
		return nil, err
	}
	defer s.close()
	s.conn.SetDeadline(h.Now().Add(namerPatience))
	slow := func(err error) error {
		return fmt.Errorf("your Hyphanet node did not work out the key of %d bytes in %d minutes, and strata hung up. "+
			"The next question asks again; a large file that compresses well takes the node longer than that every time, "+
			"and Hyphanet can then be asked only about a link you give the file (%w)", size, int(namerPatience.Minutes()), err)
	}
	fields := []string{"ClientPut", "URI=CHK@", "Identifier=1", "Verbosity=1", "GetCHKOnly=true", "Global=false", "Persistence=connection",
		"CompatibilityMode=COMPAT_1468", "DontCompress=false", "Codecs=GZIP,BZIP2,LZMA_NEW"}
	if name == "" {
		trace(fmt.Sprintf("> ClientPut with GetCHKOnly=true: %d bytes are handed to your node, which works out the key and inserts nothing", size))
	} else {
		fields = append(fields, "TargetFilename="+name) // one line: nameFits held the name to that
		trace(fmt.Sprintf("> ClientPut with GetCHKOnly=true and the file's name: %d bytes are handed to your node, "+
			"which works out the key under that name and inserts nothing", size))
	}
	fields = append(fields, "UploadFrom=direct", "DataLength="+strconv.FormatInt(size, 10), "Data", "")
	_, err = io.WriteString(s.conn, strings.Join(fields, "\n"))
	if err == nil {
		file := &reading{from: bytes}
		var sent int64
		sent, err = io.Copy(s.conn, file)
		if file.err != nil || (err == nil && sent != size) {
			return nil, fmt.Errorf("the file was said to have %d bytes and gave %d when it was handed over: it changed, or could not be read (%v)",
				size, sent, file.err)
		}
	}
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return nil, fmt.Errorf("asking Hyphanet was cut short: %w", context.Cause(ctx))
	case isTimeout(err):
		return nil, slow(err)
	default:
		return nil, fmt.Errorf("%w: the file could not be handed to your Hyphanet node whole (%v)", sdk.ErrUnreachable, err)
	}
	trace(fmt.Sprintf("Waiting for the node, %d minutes at most: it compresses, cuts and encrypts the file to learn its key", int(namerPatience.Minutes())))
	generated := ""
	for {
		m, err := s.read()
		switch {
		case err != nil && ctx.Err() != nil:
			return nil, fmt.Errorf("asking Hyphanet was cut short: %w", context.Cause(ctx))
		case isTimeout(err):
			return nil, slow(err)
		case err != nil:
			return nil, fmt.Errorf("%w: your Hyphanet node stopped talking before it told the key (%v)", sdk.ErrUnreachable, err)
		}
		switch m.name {
		case "URIGenerated":
			generated = m.fields["URI"]
		case "PutFailed", "ProtocolError":
			trace(fmt.Sprintf("< %s %d%s", m.name, m.code(), m.said()))
			return nil, fmt.Errorf("your Hyphanet node did not work out the key%s (%s, code %d)", m.said(), m.name, m.code())
		case "CloseConnectionDuplicateClientName":
			return nil, fmt.Errorf("another program connected to the node under the name strata drew, and the node ended this conversation")
		case "PutSuccessful":
			if generated == "" {
				generated = m.fields["URI"]
			}
			raw, err := toldKey(generated, m.fields["URI"], name)
			if err != nil {
				trace("< PutSuccessful, with a key strata cannot use")
				return nil, err
			}
			trace("< PutSuccessful: the node told the key; nothing was inserted")
			return raw, nil
		}
	}
}

// toldKey reads the key the node told, which it tells twice: when it knows it and when it
// is done. For the bytes alone it is three numbers and nothing behind them; under a file
// name it is three numbers, a slash and that name, as nameInKey reads it back. Anything
// else is a key nobody asked for, and none is kept: Locate makes the key that is asked
// about from the numbers and the file's name, and must arrive at what the node told.
func toldKey(generated, final, name string) ([]byte, error) {
	if generated != final {
		return nil, fmt.Errorf("your Hyphanet node told two keys for one file, and strata keeps neither")
	}
	numbers, path, named := strings.Cut(strings.TrimPrefix(generated, locatorPrefix), "/")
	k, err := readKey(numbers)
	if err != nil || k.chk == nil || chkText(k.chk) != numbers {
		return nil, fmt.Errorf("your Hyphanet node told something that is no content hash key (CHK), and strata keeps none of it")
	}
	switch told, err := url.PathUnescape(path); {
	case name == "" && named:
		return nil, fmt.Errorf("your Hyphanet node told something that is no content hash key (CHK) of the bytes alone, and strata keeps none of it")
	case name != "" && (!named || err != nil || told != name):
		return nil, fmt.Errorf("your Hyphanet node told a key that is not under the file's name, and strata keeps none of it")
	}
	return k.chk, nil
}

// reading is the file as it is handed over. It keeps the error of a read, so that a file
// that could not be read is told apart from a node that did not take it.
type reading struct {
	from io.Reader
	err  error
}

func (r *reading) Read(p []byte) (int, error) {
	n, err := r.from.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}
