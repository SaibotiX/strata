package sdktest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/SaibotiX/strata/internal/passport"
	"github.com/SaibotiX/strata/sdk"
)

// Pattern returns size bytes of test input that every test can make again: byte i is
// byte((uint32(i) * 2654435761) >> 24). A reference tool is run once over the same bytes,
// and its answer becomes the fixture a namer is held to; a file of any size costs no memory.
func Pattern(size int64) io.Reader { return &pattern{size: size} }

type pattern struct{ at, size int64 }

func (p *pattern) Read(b []byte) (int, error) {
	if p.at >= p.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(b)), p.size-p.at))
	for i := range b[:n] {
		b[i] = byte((uint32(p.at+int64(i)) * 2654435761) >> 24)
	}
	p.at += int64(n)
	return n, nil
}

// Name runs a namer over the size bytes read from r with the code strata runs it with, and
// returns the name the file would get: scheme, profile and the value in hexadecimal. It
// fails the test where strata would leave the name out: the namer panicked, did not take
// what it was given, or gave no name or one longer than sdk.NameLimit. A namer that names by
// the file's name too (sdk.Namer.UsesLabel) is run with NameOf, which says what the file is
// called.
func Name(t testing.TB, n sdk.Namer, r io.Reader, size int64) sdk.Name {
	t.Helper()
	if n.UsesLabel {
		t.Fatalf("namer %s/%s names a file by its file name too: run it with NameOf, which says what the file is called", n.Scheme, n.Profile)
	}
	return NameOf(t, n, sdk.Subject{Size: size}, r)
}

// NameOf is Name for a file that is told to the namer as about says: its size, which is
// how many bytes are read from r, and its file name, which reaches the namer only if it
// declares UsesLabel, as in strata. A reference tool is given the same bytes in a file of
// that name.
func NameOf(t testing.TB, n sdk.Namer, about sdk.Subject, r io.Reader) sdk.Name {
	t.Helper()
	name, err := compute(n, about, r)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return name
}

func compute(n sdk.Namer, about sdk.Subject, r io.Reader) (sdk.Name, error) {
	p, err := passport.Compute(context.Background(), r, about.Size, []passport.Namer{passport.Brought(n, about.Label)})
	if err != nil {
		return sdk.Name{}, fmt.Errorf("the bytes could not be read: %w", err)
	}
	if len(p.Faults) > 0 {
		return sdk.Name{}, p.Faults[0]
	}
	return p.Names[0], nil
}

// Ask runs a namer that has a program of the user's compute the name (sdk.Namer.Ask) with
// the code strata runs it with, against the fake host h, which plays that program: it
// hands over the bytes read from r, of a file that is as about says, and returns the name
// the file would get and the lines the namer traced. It returns an error where strata
// would keep no name: the namer returned one, broke, gave no usable name, or did not read
// the bytes to their end. The user's switch (sdk.Namer.Grant) is strata's to look at, not
// the namer's: here it is taken as on.
func Ask(n sdk.Namer, h sdk.Host, about sdk.Subject, r io.Reader) (sdk.Name, []string, error) {
	var lines []string
	var mu sync.Mutex
	name, _, err := passport.Ask(context.Background(), n, h, about, r, func(line string) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, line)
	})
	mu.Lock()
	defer mu.Unlock()
	return name, slices.Clone(lines), err
}

// PatternLabel is what CheckNamer calls the file it has a namer name, where the namer names
// by the file's name too.
const PatternLabel = "pattern.bin"

// CheckNamer runs the checks every namer must pass before its names are compared with a
// reference tool's: what it declares is valid; it names no bytes, one byte and several
// megabytes; the name does not depend on the pieces the bytes arrive in, nor on a piece
// being overwritten once written; one changed byte changes the name; and Text or
// TextUnder, where one is set, has something to show. A namer that declares UsesLabel names a file called
// PatternLabel here, and must give the same bytes another name under another file name, also
// one in other letters than ASCII and one of 255 bytes, and the same name under the same
// one. CheckPlugin runs all of it for every namer of a plugin. Of a namer that has a
// program compute the name (sdk.Namer.Ask) only what it declares is checked: what it sends
// and what it makes of the answers is tested with Ask, against a host that plays the
// program.
func CheckNamer(t testing.TB, n sdk.Namer) {
	t.Helper()
	if err := n.Validate(); err != nil {
		t.Errorf("the namer is not valid:\n%v", err)
	}
	if n.New == nil {
		return
	}
	label := ""
	if n.UsesLabel {
		label = PatternLabel
	}
	for _, size := range []int64{0, 1, 4097, 3<<20 + 17} {
		about := sdk.Subject{Size: size, Label: label}
		data, _ := io.ReadAll(Pattern(size))
		whole, err := compute(n, about, bytes.NewReader(data))
		if err != nil {
			t.Errorf("of %d bytes: %v", size, err)
			return
		}
		if pieces := inPieces(n, about, data); pieces != whole.Value {
			t.Errorf("namer %s/%s calls %d bytes %s when they arrive in blocks of 1 MiB and %s when they arrive in other pieces, "+
				"each overwritten after its Write: a name depends on the bytes alone, and Write keeps no reference to them",
				n.Scheme, n.Profile, size, whole.Value, pieces)
		}
		if n.UsesLabel && size == 4097 {
			checkLabels(t, n, data, whole)
		}
		if size > 0 {
			data[size/2] ^= 1
			if other, err := compute(n, about, bytes.NewReader(data)); err == nil && other.Value == whole.Value {
				t.Errorf("namer %s/%s gives %d bytes the same name after one of them changed", n.Scheme, n.Profile, size)
			}
		}
		if n.Text != nil && n.Text(whole) == "" {
			t.Errorf("namer %s/%s has a Text function that writes nothing for the name %s", n.Scheme, n.Profile, whole.Value)
		}
		if n.TextUnder != nil && n.TextUnder(whole, label) == "" {
			t.Errorf("namer %s/%s has a TextUnder function that writes nothing for the name %s under the file name %q", n.Scheme, n.Profile, whole.Value, label)
		}
	}
}

// checkLabels holds a namer that declares UsesLabel to it: data, which it called whole as
// a file named PatternLabel, has that name again under the same file name and another under
// every other.
func checkLabels(t testing.TB, n sdk.Namer, data []byte, whole sdk.Name) {
	t.Helper()
	size := int64(len(data))
	if again, err := compute(n, sdk.Subject{Size: size, Label: PatternLabel}, bytes.NewReader(data)); err != nil || again.Value != whole.Value {
		t.Errorf("namer %s/%s calls the same %d bytes under the same file name %s and then %s (%v)", n.Scheme, n.Profile, size, whole.Value, again.Value, err)
	}
	for _, other := range []string{"Pattern.bin", "pattern.bin ", "p\u00e4ttern \u6587\u4ef6.bin", strings.Repeat("n", 255)} {
		named, err := compute(n, sdk.Subject{Size: size, Label: other}, bytes.NewReader(data))
		switch {
		case err != nil:
			t.Errorf("of a file called %q: %v", other, err)
		case named.Value == whole.Value:
			t.Errorf("namer %s/%s declares that it names a file by its file name too, and gives %d bytes one name as %q and as %q",
				n.Scheme, n.Profile, size, PatternLabel, other)
		}
	}
}

// inPieces names data handed over in pieces of changing lengths, through one buffer that
// is overwritten after every Write, and returns the name in hexadecimal.
func inPieces(n sdk.Namer, about sdk.Subject, data []byte) string {
	run := n.New(about)
	lengths := []int{1, 7, 4096, 65537, 3, 262145}
	buf := make([]byte, 262145)
	for i := 0; len(data) > 0; i++ {
		piece := buf[:min(lengths[i%len(lengths)], len(data))]
		copy(piece, data)
		run.Write(piece)
		for j := range piece {
			piece[j] = 0xff
		}
		data = data[len(piece):]
	}
	return sdk.NameFromBytes(n.Scheme, run.Sum()).Value
}
