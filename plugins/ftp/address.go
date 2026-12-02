package ftp

// Addresses: a folder row and a link into who is asked (target) and for what (a path), and
// a copy in a folder into its locator.
//
// The path of an ftp: address is read as RFC 1738 section 3.2.2 has it: its parts are
// decoded and lead from the directory the login starts in, so ftp://host/pub/x asks for
// "pub/x", and only ftp://host/%2Fpub/x asks for "/pub/x". The parts are joined with
// slashes into one path instead of being walked with CWD, which common servers
// understand (RFC 3659 section 6 calls it TVFS).
//
// Everything that is sent comes through here, and nothing that could end a command line
// and start another passes: see sendable.

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

const (
	defaultPort = 21   // RFC 1738 section 3.2
	maxAddress  = 2048 // the longest address read from a row or a link
	maxPath     = 1024 // the longest path sent
	maxName     = 255  // the longest file name asked for in a folder
)

// target is who is asked, and as whom. One conversation in a call serves one target.
type target struct {
	host     string // in lower case; an IPv6 address without its brackets
	port     int
	user     string // "" for a guest
	password string // what the user entered: never sent, shown or kept in the clear
	plain    bool   // the user allows this login over a connection that is not encrypted
	own      bool   // the user says this server makes its own certificate
}

// addr is the address to dial.
func (t target) addr() string { return bracketed(t.host) + ":" + strconv.Itoa(t.port) }

// name is what people call the server, and the holder of a copy: the host, and the port
// if it is not FTP's own.
func (t target) name() string {
	if t.port == defaultPort {
		return bracketed(t.host)
	}
	return t.addr()
}

// account is the name of the login where it is somebody's: the name of an account the
// user entered, in a row or in a link. It is how a provider knows its customer, often an
// e-mail address, and is shown nowhere. "anonymous" and "ftp" are the names of a guest,
// whoever wrote them, and "anonymous" is what strata sends where no name was given: they
// are nobody's, stay readable, and tell the reader that no account was used.
func (t target) account() string {
	if strings.EqualFold(t.user, "anonymous") || strings.EqualFold(t.user, "ftp") {
		return ""
	}
	return t.user
}

// guest says the login carries nothing of the user: no name or a conventional one, and no
// password. Such a login may go unencrypted, and gets the fixed password "strata".
func (t target) guest() bool { return t.password == "" && t.account() == "" }

// mask removes the user's password and the name of the account from text that is shown to
// people, wherever they stand: a server repeats what it was sent ("331 Password required
// for ...") and names the directory of a login after it.
func (t target) mask(text string) string {
	first, second := t.password, t.account()
	if len(second) > len(first) {
		first, second = second, first // the longer one first: it may hold the other
	}
	for _, hidden := range []string{first, second} {
		if hidden != "" {
			text = strings.ReplaceAll(text, hidden, "***")
		}
	}
	return text
}

// fit makes text about this login fit to show, at most most runes of it: masked, then
// cleaned and cut. In this order: cut first, the half of a secret that stood before the
// cut would be left at the end of the line.
func (t target) fit(text string, most int) string { return clean(t.mask(text), most) }

// show makes a path fit for a trace or an error.
func (t target) show(path string) string { return t.fit(path, 200) }

func bracketed(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// folder is a row whose address was accepted.
type folder struct {
	row sdk.Source
	t   target
	// path is the folder as it is sent: "" for the directory the login starts in, and
	// never with a slash at its end, except "/" itself.
	path string
	// prefix is what the locator of every copy in this folder starts with.
	prefix string
}

// locator is the identity of the copy named name in this folder:
//
//	ftp://[user@]host[:port]/[folder/]name
//
// The host in lower case, the port only if it is not 21, the user only if the row has one
// and it is no guest, never a password. Folder and name are percent-encoded part by part:
// letters, digits and -._~!$&'()*+,=:@ stand for themselves, every other byte as %XX in
// upper case. A folder that starts at the server's root starts with %2F.
func (d folder) locator(name string) string { return d.prefix + escape(name, pathMarks) }

// pathOf returns the path of a copy this row reported before. A locator that does not lie
// directly in the row's folder at its present address is not the row's: it moved since.
func (d folder) pathOf(locator string) (path string, here bool) {
	rest, here := strings.CutPrefix(locator, d.prefix)
	if !here || d.prefix == "" {
		return "", false
	}
	name, err := url.PathUnescape(rest)
	if err != nil || !isSegment(name) || escape(name, pathMarks) != rest {
		return "", false
	}
	return join(d.path, name), true
}

// readFolder reads a row. The address is typed like ftp://host[:port]/folder/, also
// without "ftp://". Its login stands in the row's own fields, so that the password is
// kept as a secret.
func readFolder(row sdk.Source) (folder, error) {
	typed := strings.TrimSpace(row.Values[addressField])
	if typed == "" {
		return folder{}, errors.New("the folder has no address")
	}
	if !strings.Contains(typed, "://") {
		typed = "ftp://" + typed
	}
	u, err := parse(typed)
	if err != nil {
		return folder{}, fmt.Errorf("the folder's address %v; type it like ftp://ftp.example.org/pub/files/", err)
	}
	if u.User != nil {
		return folder{}, errors.New("the folder's address has a login in it: put it into User name and Password, where the password is kept secret")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return folder{}, errors.New("the folder's address has a ? or # in it: write them as %3F and %23 if they belong to the folder's name")
	}
	t, err := server(u)
	if err != nil {
		return folder{}, fmt.Errorf("the folder's address %v", err)
	}
	t.user, t.password = row.Values[userField], row.Values[passwordField]
	t.plain = row.Values[plainField] == "true"
	t.own = row.Values[ownField] == "true"
	if err := sendable(t.user); err != nil {
		return folder{}, fmt.Errorf("the user name %v", err)
	}
	if err := sendable(t.password); err != nil {
		return folder{}, fmt.Errorf("the password %v", err)
	}
	path, _, err := readPath(u.EscapedPath())
	if err != nil {
		return folder{}, fmt.Errorf("the folder's path %v", err)
	}
	d := folder{row: row, t: t, path: path, prefix: "ftp://"}
	if !t.guest() && t.user != "" {
		d.prefix += escape(t.user, "") + "@"
	}
	d.prefix += t.name() + "/"
	if path != "" {
		d.prefix += strings.TrimSuffix(escapePath(path), "/") + "/"
	}
	return d, nil
}

// readLink reads an ftp: link the user gave for a file:
//
//	ftp://[user[:password]@]host[:port]/path[;type=a|i|d]
//
// The error never repeats the link: it may hold a password.
func readLink(link string) (target, string, error) {
	if len(link) > maxAddress {
		return target{}, "", errors.New("an ftp: link is too long to be an address")
	}
	u, err := parse(link)
	if err != nil {
		return target{}, "", fmt.Errorf("an ftp: link %v", err)
	}
	t, err := server(u)
	if err != nil {
		return target{}, "", fmt.Errorf("an ftp: link %v", err)
	}
	if u.User != nil {
		t.user = u.User.Username()
		t.password, _ = u.User.Password()
	}
	if err := sendable(t.user); err != nil {
		return target{}, "", fmt.Errorf("the user name in a link to %s %v", t.host, err)
	}
	if err := sendable(t.password); err != nil {
		return target{}, "", fmt.Errorf("the password in a link to %s %v", t.host, err)
	}
	// FTP has no query: a question mark belongs to the file's name. What follows a # is
	// for the program that opens the file, and is not part of the address.
	escaped := u.EscapedPath()
	if u.RawQuery != "" || u.ForceQuery {
		escaped += "%3F" + u.RawQuery
	}
	path, isFolder, err := readPath(escaped)
	switch {
	case err != nil:
		return target{}, "", fmt.Errorf("the path in a link to %s %v", t.host, err)
	case isFolder:
		return target{}, "", fmt.Errorf("a link to %s names a folder, not a file: strata checks links to files", t.host)
	}
	return t, path, nil
}

// parse reads an address of the scheme ftp. Its errors complete "the address ...".
func parse(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	switch {
	case err != nil || u.Opaque != "":
		return nil, errors.New("cannot be read as an address") // url's own error repeats the text, password and all
	case strings.EqualFold(u.Scheme, "ftps"):
		return nil, errors.New("starts with ftps://, FTP that is encrypted from the first byte, which strata does not speak; " +
			"with ftp:// it encrypts wherever the server offers that")
	case !strings.EqualFold(u.Scheme, "ftp"):
		return nil, errors.New("is no ftp:// address")
	}
	return u, nil
}

// server reads host and port. Its errors complete "the address ...".
func server(u *url.URL) (target, error) {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !isHostName(host) {
		return target{}, errors.New("has no host name strata can ask; a name in other letters than ASCII is written in its xn-- form")
	}
	port := defaultPort
	if text := u.Port(); text != "" {
		number, err := strconv.Atoi(text)
		if err != nil || number < 1 || number > 65535 {
			return target{}, errors.New("has a port that is no number from 1 to 65535")
		}
		port = number
	}
	return target{host: host, port: port}, nil
}

// readPath turns the path of an address into the path that is sent. isFolder says the
// address names a folder: it ends in a slash, is empty, or says ";type=d".
func readPath(escaped string) (path string, isFolder bool, err error) {
	escaped = strings.TrimPrefix(escaped, "/")
	isFolder = escaped == "" || strings.HasSuffix(escaped, "/")
	parts := strings.Split(escaped, "/")
	last := &parts[len(parts)-1]
	if at := strings.LastIndex(*last, ";"); at >= 0 && len(*last)-at == len(";type=x") && strings.EqualFold((*last)[at:at+6], ";type=") {
		switch (*last)[at+6] {
		case 'd', 'D':
			isFolder = true
			fallthrough
		case 'a', 'A', 'i', 'I': // how to transfer the file: nothing is transferred
			*last = (*last)[:at]
		}
	}
	for _, part := range parts {
		part, err := url.PathUnescape(part)
		switch {
		case err != nil:
			return "", false, errors.New("has a % that is no %-code")
		case part == "":
			continue // "a//b": RFC 1738 would change into a directory without a name
		case path == "" || strings.HasSuffix(path, "/"):
			path += part
		default:
			path += "/" + part
		}
	}
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	if err := sendable(path); err != nil {
		return "", false, err
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return "", false, errors.New("has a part that is only dots: strata asks for a path as it is written, not for one that climbs")
		}
	}
	if len(path) > maxPath {
		return "", false, errors.New("is longer than strata asks for")
	}
	return path, isFolder, nil
}

// sendable says whether text can stand in a command line as it is. A line ends at CR LF,
// so neither may occur, nor NUL, with which Telnet pads a lone CR. The byte 0xFF opens a
// Telnet command (RFC 959 section 3.1.1.5.2): a server may want it doubled or not, and a
// name with it cannot be asked for under either reading. A space at either end would be
// cut off by servers that trim a line. The errors complete "the path ...".
func sendable(text string) error {
	switch {
	case strings.ContainsAny(text, "\r\n\x00"):
		return errors.New("holds a line break or a zero byte: strata does not send it, because a server would read what follows as a command")
	case strings.Contains(text, "\xff"):
		return errors.New("holds the byte FF, which FTP reads as the start of a Telnet command: it cannot be asked for")
	case strings.HasPrefix(text, " ") || strings.HasSuffix(text, " "):
		return errors.New("starts or ends with a space, which a server may cut off: it cannot be asked for reliably")
	}
	return nil
}

// isSegment reports whether name can be asked for as one name in a folder: one part of a
// path, in text a server can take. A backslash is refused because some servers read it as
// a slash.
func isSegment(name string) bool {
	if name == "" || len(name) > maxName || name == "." || name == ".." || !utf8.ValidString(name) || sendable(name) != nil {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return r == '/' || r == '\\' || unicode.IsControl(r) })
}

// join puts a name behind a folder.
func join(dir, name string) string {
	switch {
	case dir == "":
		return name
	case strings.HasSuffix(dir, "/"):
		return dir + name
	}
	return dir + "/" + name
}

// pathMarks are the characters, beside letters, digits and "-._~", that stand for
// themselves in one part of a locator's path (RFC 3986 section 3.3, without the semicolon,
// which starts ";type=" in an ftp: address).
const pathMarks = "!$&'()*+,=:@"

// escapePath writes a path as sent into the path of a locator: part by part, and a
// leading slash as %2F, which is how an ftp: address says "from the root".
func escapePath(path string) string {
	rooted := strings.HasPrefix(path, "/")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i, part := range parts {
		parts[i] = escape(part, pathMarks)
	}
	if rooted {
		return "%2F" + strings.Join(parts, "/")
	}
	return strings.Join(parts, "/")
}

// escape percent-encodes every byte that is not a letter, a digit, one of "-._~" or in keep.
func escape(text, keep string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			strings.IndexByte("-._~", c) >= 0, strings.IndexByte(keep, c) >= 0:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}

// isHostName reports whether text can be the name or address of a host, in lower case. It
// is no proof that such a host exists, only that nothing else hides in it. Names are
// ASCII: strata keeps a name the user typed in other letters in its xn-- form.
func isHostName(text string) bool {
	if text == "" || len(text) > 253 {
		return false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && strings.IndexByte("-._:", c) < 0 {
			return false
		}
	}
	return true
}

// clean makes text from outside fit to show: valid UTF-8, on one line, without characters
// that do not print or that turn the direction of text, and no longer than most runes.
// Text a server sent, a command and a path are shown through target.fit, which masks first.
func clean(text string, most int) string {
	words := strings.FieldsFunc(strings.ToValidUTF8(text, "�"), func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	})
	runes := []rune(strings.Join(words, " "))
	if len(runes) > most {
		runes = append(runes[:most], '…')
	}
	return string(runes)
}
