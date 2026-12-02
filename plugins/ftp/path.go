package ftp

// Asking a server about one path, on the control connection alone, and reading its answer.
//
// The question is MLST where the server lists it (RFC 3659 section 7), otherwise SIZE with
// MDTM (sections 3 and 4), after TYPE I: in text mode some servers refuse SIZE and others
// count line ends in, so a size from there would be that of other bytes.
//
// What 550 means. FTP has one answer for "no such file", "you may not", "that is a folder"
// and "not in this mode", and the words beside it cannot be trusted: one server says "not a
// plain file" of a file that is missing, another "No such file" of a folder that is there.
// So strata reads no words. A 550 is the server's "it is not there" only if the same
// conversation showed that the server lets this login look where the file would be:
//
//	the file is absent     MLST path -> 550, or without MLST: SIZE and MDTM -> 550 (in
//	                       TYPE I) and CWD path refused, so it is no folder either;
//	and that is proof      CWD into the folder of the path -> 250, or it is the directory
//	                       the login starts in. Whoever may enter a folder is told what is
//	                       in it; a 550 there is about the file and not about the way.
//	or the folder is gone  CWD folder refused, MLST folder -> 550, and the same proof one
//	                       level up (at most maxClimb levels). Without MLST a folder that
//	                       is gone cannot be told from one that is closed.
//
// Everything else is no answer: the file's source fails with the reason, and nothing is
// said to be gone. A server set up to deny one name by rule answers like one that lacks
// it; to the login that asked, that name is not there.
//
// CWD moves the conversation, and an ftp: path starts where the login starts. So before
// the first CWD the server is asked where that is (PWD), and from then on every path is
// sent whole, from the root.

import (
	"fmt"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// state is what a server said about one path.
type state int8

const (
	unsure  state = iota // neither yes nor no: why says what happened
	there                // a file is there
	absent               // nothing is there, and the server proved it
	aFolder              // a folder is there
)

// entry is a server's answer about one path.
type entry struct {
	state state
	size  int64     // of a file that is there; 0 when the server does not say
	born  time.Time // when the server says the file was last changed; zero when it does not say
	why   error     // for unsure
}

// maxClimb is how many folders above a file are asked about when the file's own folder
// cannot be entered.
const maxClimb = 8

// look says what the server answers about one path, and asks about it once in a
// conversation: a link into a folder that is also a row names the same file as the row's
// question does. The error is that of the conversation: after it nothing more can be
// asked. An answer that settles nothing is an entry that is unsure.
func (s *session) look(path string) (entry, error) {
	if e, asked := s.looked[path]; asked {
		return e, nil
	}
	e, err := s.inquire(path)
	if err == nil {
		s.looked[path] = e
	}
	return e, err
}

// inquire puts the question about one path to the server.
func (s *session) inquire(path string) (entry, error) {
	if _, listed := s.feat["MLST"]; !listed || s.noMLST {
		return s.bySize(path, false)
	}
	r, err := s.ask(replyPatience, "MLST "+s.wire(path))
	if err != nil {
		return entry{}, err
	}
	switch r.code {
	case 250:
	case 550:
		return s.missing(path)
	case 500, 502: // listed, and not known after all
		s.noMLST = true
		return s.bySize(path, false)
	default:
		return s.doubt(r, "MLST")
	}
	fact, isEntry := facts(r)
	if !isEntry {
		return entry{why: fmt.Errorf("%s answered MLST without the facts of a file", s.t.name())}, nil
	}
	switch kind := strings.ToLower(fact["type"]); kind {
	case "file":
	case "dir", "cdir", "pdir":
		return entry{state: aFolder}, nil
	default:
		// A link, or a type of the server's own: the facts are those of the link (a few
		// bytes for a file of many kilobytes). SIZE and MDTM follow it to what a transfer
		// would send.
		return s.bySize(path, true)
	}
	e := entry{state: there, born: moment(fact["modify"], s.host.Now())}
	// What MLST leaves out (a server may switch facts off), the older commands may say.
	var sized bool
	if e.size, sized = number(fact["size"]); !sized {
		if e.size, err = s.size(path); err != nil {
			return entry{}, err
		}
	}
	if _, dated := fact["modify"]; !dated {
		if e.born, err = s.modified(path); err != nil {
			return entry{}, err
		}
	}
	return e, nil
}

// size asks for the size of a file that is known to be there; 0 when the server keeps it.
func (s *session) size(path string) (int64, error) {
	if ok, err := s.typeI(); err != nil || !ok {
		return 0, err
	}
	r, err := s.ask(replyPatience, "SIZE "+s.wire(path))
	if err != nil || r.code != 213 {
		return 0, err
	}
	size, _ := number(r.lines[0])
	return size, nil
}

// bySize asks with SIZE and MDTM. exists says that MLST already showed something at the
// path, so a refusal here is not about absence.
func (s *session) bySize(path string, exists bool) (entry, error) {
	if ok, err := s.typeI(); err != nil {
		return entry{}, err
	} else if !ok {
		return entry{why: fmt.Errorf("%s does not switch to binary mode (TYPE I), so the sizes it states are not those of the bytes", s.t.name())}, nil
	}
	size, err := s.ask(replyPatience, "SIZE "+s.wire(path))
	if err != nil {
		return entry{}, err
	}
	switch size.code {
	case 213:
		e := entry{state: there}
		e.size, _ = number(size.lines[0])
		e.born, err = s.modified(path)
		return e, err
	case 550, 500, 502: // 500 and 502: a server from before SIZE; MDTM may be older
	default:
		return s.doubt(size, "SIZE")
	}
	date, err := s.ask(replyPatience, "MDTM "+s.wire(path))
	if err != nil {
		return entry{}, err
	}
	unknown := func(r reply) bool { return r.code == 500 || r.code == 502 }
	switch {
	case date.code == 213 || date.code == 550 || (unknown(date) && size.code == 550):
	case unknown(date):
		return entry{why: fmt.Errorf("%w: %s knows neither MLST nor SIZE nor MDTM: it cannot be asked about a file without fetching it",
			sdk.ErrUnsupported, s.t.name())}, nil
	default:
		return s.doubt(date, "MDTM")
	}
	// No size: a folder, nothing at all, or a file whose size the server keeps to itself
	// (RFC 3659 section 4.2 lets it). CWD tells the folder.
	full, ok, err := s.whole(path)
	if err != nil {
		return entry{}, err
	}
	if ok {
		entered, err := s.enter(full)
		if err != nil {
			return entry{}, err
		}
		if entered {
			return entry{state: aFolder}, nil
		}
	}
	switch {
	case date.code == 213 && !ok:
		return entry{why: fmt.Errorf("%s tells a date and no size for %s, and not where this login starts (PWD): "+
			"strata cannot tell a folder from a file whose size the server keeps", s.t.name(), s.t.show(path))}, nil
	case date.code == 213: // some servers answer MDTM for a folder; where CWD is refused, it is a file
		return entry{state: there, born: moment(date.lines[0], s.host.Now())}, nil
	case exists:
		return entry{why: fmt.Errorf("%s lists %s and tells no size for it: it is a link that leads nowhere, or no file", s.t.name(), s.t.show(path))}, nil
	}
	return s.missing(path)
}

// modified asks when a file was last changed. A server that does not say, or says what is
// no date, leaves the file without one.
func (s *session) modified(path string) (time.Time, error) {
	r, err := s.ask(replyPatience, "MDTM "+s.wire(path))
	if err != nil || r.code != 213 {
		return time.Time{}, err
	}
	return moment(r.lines[0], s.host.Now()), nil
}

// typeI switches to binary mode once, and says whether the server did.
func (s *session) typeI() (bool, error) {
	if s.binary == 0 {
		r, err := s.ask(replyPatience, "TYPE I")
		if err != nil {
			return false, err
		}
		s.binary = -1
		if r.code == 200 {
			s.binary = 1
		}
	}
	return s.binary > 0, nil
}

// missing decides what a 550 about path is worth: proof that nothing is there, or nothing.
func (s *session) missing(path string) (entry, error) {
	full, ok, err := s.whole(path)
	if err != nil {
		return entry{}, err
	}
	if !ok {
		return entry{why: s.nowhere(path)}, nil
	}
	proven, err := s.proves(parent(full), 0)
	if err != nil {
		return entry{}, err
	}
	if !proven {
		return entry{why: fmt.Errorf("%s says no to %s and does not let this login into its folder: the file may be gone, "+
			"or the folder closed, and FTP has one answer for both", s.t.name(), s.t.show(path))}, nil
	}
	return entry{state: absent}, nil
}

// nowhere is why a 550 is no proof at a server that does not say where the login starts.
func (s *session) nowhere(path string) error {
	return fmt.Errorf("%s says no to %s, but not where this login starts (PWD): strata cannot look into the folder, "+
		"so a missing file cannot be told from a closed one", s.t.name(), s.t.show(path))
}

// proves reports whether a 550 about something directly in dir is the server's "it is not
// there": the login may enter dir, or dir itself is provably not there.
func (s *session) proves(dir string, climbed int) (bool, error) {
	if proven, asked := s.inside[dir]; asked {
		return proven, nil
	}
	proven, err := s.enter(dir)
	if _, listed := s.feat["MLST"]; err == nil && !proven && listed && !s.noMLST && climbed < maxClimb && dir != "/" {
		var r reply
		if r, err = s.ask(replyPatience, "MLST "+dir); err == nil {
			fact, _ := facts(r)
			switch {
			case r.code == 550:
				proven, err = s.proves(parent(dir), climbed+1)
			case r.code == 250 && strings.EqualFold(fact["type"], "file"):
				proven = true // nothing lies below a file
			}
		}
	}
	if err != nil {
		return false, err
	}
	s.inside[dir] = proven
	return proven, nil
}

// enter asks to change into a directory, given whole, and reports whether the server let
// strata in; a directory is asked once. The one the login starts in needs no asking.
func (s *session) enter(dir string) (bool, error) {
	if dir == s.start {
		return true, nil
	}
	if entered, asked := s.entered[dir]; asked {
		return entered, nil
	}
	r, err := s.ask(replyPatience, "CWD "+dir)
	if err != nil {
		return false, err
	}
	s.entered[dir] = r.code/100 == 2
	return s.entered[dir], nil
}

// folder sees that a row's folder is there, for Check. Its error is the row's.
func (s *session) folder(path string) error {
	full, ok, err := s.whole(path)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s does not say where this login starts (PWD), so strata cannot look for a folder there", s.t.name())
	}
	entered, err := s.enter(full)
	switch {
	case err != nil:
		return err
	case !entered:
		return fmt.Errorf("%w: %s does not let this login into the folder %s: it is not there, or closed", sdk.ErrNotReady, s.t.name(), s.t.show(full))
	}
	s.note("the login works and the folder " + s.t.show(full) + " is there")
	return nil
}

// whole returns path from the server's root: as it is if it starts there, otherwise behind
// the directory the login starts in. The server is asked for that directory once, before
// anything can move the conversation. ok is false when it does not say: then strata stays
// where it is, and no CWD is sent.
func (s *session) whole(path string) (full string, ok bool, err error) {
	if s.start == "" && !s.lostAt {
		r, err := s.ask(replyPatience, "PWD")
		if err != nil {
			return "", false, err
		}
		dir, isQuoted := quoted(r.lines[len(r.lines)-1])
		if r.code != 257 || !isQuoted || !strings.HasPrefix(dir, "/") || sendable(dir) != nil || len(dir) > maxPath {
			s.lostAt = true
		} else if s.start = dir; len(dir) > 1 {
			s.start = strings.TrimSuffix(dir, "/")
		}
	}
	switch {
	case s.lostAt:
		return "", false, nil
	case path == "":
		return s.start, true, nil
	}
	return s.wire(path), true, nil
}

// wire is a path as it is sent: as the address has it while the conversation stands where
// the login started, and whole once strata knows where that is, because from then on it
// may have moved.
func (s *session) wire(path string) string {
	if s.start == "" || strings.HasPrefix(path, "/") {
		return path
	}
	return join(s.start, path)
}

// parent is the folder a path lies in. The path is whole.
func parent(full string) string {
	if at := strings.LastIndex(full, "/"); at > 0 {
		return full[:at]
	}
	return "/"
}

// doubt is the answer for a reply that says neither yes nor no. A server that wants a
// login for the question ends the conversation: it would say the same to every other.
func (s *session) doubt(r reply, command string) (entry, error) {
	err := s.refused(r, command)
	if r.code == 530 || r.code == 532 {
		return entry{}, err
	}
	return entry{why: err}, nil
}

// digests names the algorithms strata takes from a server, best first, as the names of the
// passport and the length of each in hex digits. FEAT writes them like "SHA-256".
var digests = []struct {
	scheme string
	digits int
}{{"sha256", 64}, {"sha1", 40}, {"md5", 32}}

// schemeOf returns the passport's name for a hash as a server writes it, or "".
func schemeOf(written string) string {
	plain := strings.ToLower(strings.ReplaceAll(strings.TrimSuffix(written, "*"), "-", ""))
	for _, h := range digests {
		if h.scheme == plain {
			return plain
		}
	}
	return ""
}

// hashes reports whether the server can be asked for a hash strata can use (the HASH
// command of draft-ietf-ftpext2-hash-03, which few servers offer).
func (s *session) hashes() bool {
	if s.hasher == "" {
		s.hasher = "-"
		best := len(digests)
		for _, offered := range strings.Split(s.feat["HASH"], ";") {
			offered = strings.TrimSpace(offered)
			for rank, h := range digests {
				if schemeOf(offered) == h.scheme && rank < best {
					best, s.hasher = rank, offered
				}
			}
		}
	}
	return s.hasher != "-"
}

// hash says which names the server states for a file whose size it stated as size, and
// has it hash a file once in a conversation. Whatever goes wrong, the file is there all
// the same and only goes without names: the conversation may be lost over it, which is
// why this is asked last.
func (s *session) hash(path string, size int64) []sdk.Name {
	names, asked := s.hashed[path]
	if !asked {
		names = s.digest(path, size)
		s.hashed[path] = names
	}
	return names
}

// digest asks the server for the hash of one file.
func (s *session) digest(path string, size int64) []sdk.Name {
	if !s.hashes() {
		return nil
	}
	if !strings.HasSuffix(s.hasher, "*") { // the asterisk marks the one that is selected
		r, err := s.ask(replyPatience, "OPTS HASH "+s.hasher)
		if err != nil || r.code != 200 {
			s.hasher = "-"
			return nil
		}
		s.hasher += "*"
	}
	r, err := s.ask(hashPatience, "HASH "+s.wire(path))
	if err != nil || r.code != 213 {
		return nil
	}
	// "213 SHA-256 0-49 169cd22282da7f14... filename.ext": the algorithm, the bytes that
	// were hashed, the hash. The draft's examples leave open whether the range ends at the
	// last byte or behind it, so both are a whole file.
	said := strings.Fields(r.lines[len(r.lines)-1])
	if len(said) < 3 {
		return nil
	}
	from, to, _ := strings.Cut(said[1], "-")
	end, counted := number(to)
	if from != "0" || !counted || (end != size && end != size-1) {
		return nil
	}
	value := strings.ToLower(said[2])
	for _, h := range digests {
		if h.scheme == schemeOf(said[0]) && len(value) == h.digits && strings.Trim(value, "0123456789abcdef") == "" {
			return []sdk.Name{{Scheme: h.scheme, Value: value}}
		}
	}
	return nil
}
