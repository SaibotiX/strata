package usenet

// What the user typed into the settings, read into servers, indexers and newsgroups. A
// form is filled in by people: a host may come with a port or a scheme, an address without
// one. A row that still cannot be used is a fault of that row, and the other rows are asked.

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// server is one news server row.
type server struct {
	id, name  string // the row, and what people call it
	host      string
	port      int
	encrypted bool
	user      string
	password  string
}

// addr is the server as the host dials it.
func (s server) addr() string {
	host := s.host
	if strings.Contains(host, ":") { // an IPv6 address
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(s.port)
}

// startTLS says the connection starts in the clear and is upgraded (RFC 4642). Port 119 is
// the one port where a server expects that; every other port speaks TLS from the first byte.
func (s server) startTLS() bool { return s.encrypted && s.port == 119 }

// indexer is one Newznab indexer row.
type indexer struct {
	id, name string
	api      string // the address of its API, ending in /api
	key      string
}

// setup is the settings as the plugin uses them.
type setup struct {
	servers  []server
	indexers []indexer
	groups   []string
	rows     int // server rows that are switched on, usable or not
	faults   []fault
	notes    []string // remarks on the settings, for the trace
}

// fault is a row that cannot be used as it stands.
type fault struct {
	id  string
	err error
}

// report tells the sink which rows are unusable and what was odd about the rest.
func (set setup) report(out sdk.Sink) {
	for _, note := range set.notes {
		out.Trace(note)
	}
	for _, f := range set.faults {
		out.Failed(f.id, f.err)
	}
}

func readSetup(s sdk.Settings) setup {
	var set setup
	for _, row := range s.Sources {
		var err error
		switch row.Kind {
		case kindServer:
			set.rows++
			var srv server
			if srv, err = readServer(row); err == nil {
				set.servers = append(set.servers, srv)
			}
		case kindIndexer:
			var x indexer
			if x, err = readIndexer(row); err == nil {
				set.indexers = append(set.indexers, x)
			}
		}
		if err != nil {
			set.faults = append(set.faults, fault{row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err)})
		}
	}
	for _, name := range strings.FieldsFunc(s.Values["groups"], func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		switch {
		case !validGroup(name):
			set.notes = append(set.notes, fmt.Sprintf("%q is not the name of a newsgroup and is left out", shorten(tidy(name), 80)))
		case len(set.groups) == maxGroups:
			set.notes = append(set.notes, fmt.Sprintf("only the first %d newsgroups are looked through; %s is left out", maxGroups, name))
		default:
			set.groups = append(set.groups, name)
		}
	}
	return set
}

func readServer(row sdk.Source) (server, error) {
	srv := server{id: row.ID, name: row.Name, encrypted: row.Values["encrypted"] != "false",
		user: row.Values["user"], password: row.Values["password"]}
	host, port := splitHost(strings.TrimSpace(row.Values["host"]))
	if host == "" || strings.ContainsAny(host, "/\\ \t\r\n\x00@?#[]") {
		return server{}, fmt.Errorf("%q is not the address of a news server; it looks like news.example.com", shorten(tidy(row.Values["host"]), 80))
	}
	srv.host = host
	// A port written into the address was put there on purpose; the port field may
	// just hold its default.
	if port == "" {
		port = strings.TrimSpace(row.Values["port"])
	}
	if port == "" {
		port = defaultPort
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return server{}, fmt.Errorf("the port %q is not a number from 1 to 65535", shorten(tidy(port), 20))
	}
	srv.port = n
	if srv.name == "" {
		srv.name = host
	}
	// A line break would start a second command, and the server cuts a command at 512
	// octets (RFC 3977 section 3.1).
	for _, field := range [][2]string{{"user name", srv.user}, {"password", srv.password}} {
		if strings.ContainsAny(field[1], "\r\n\x00") || len(field[1]) > 480 {
			return server{}, fmt.Errorf("the %s cannot be sent to a news server: it is too long or contains a line break", field[0])
		}
	}
	return srv, nil
}

// splitHost takes a server as people write it (a bare name, name:port, or with a scheme in
// front) apart into host and port. The host is what the reach rule of the manifest sees.
func splitHost(typed string) (host, port string) {
	if strings.Contains(typed, "://") {
		u, err := url.Parse(typed)
		if err != nil {
			return "", ""
		}
		return u.Hostname(), u.Port()
	}
	if strings.HasPrefix(typed, "[") { // [IPv6] or [IPv6]:port
		if end := strings.IndexByte(typed, ']'); end > 0 {
			return typed[1:end], strings.TrimPrefix(typed[end+1:], ":")
		}
		return "", ""
	}
	if at := strings.LastIndexByte(typed, ':'); at >= 0 && strings.Count(typed, ":") == 1 {
		return typed[:at], typed[at+1:]
	}
	return typed, ""
}

func readIndexer(row sdk.Source) (indexer, error) {
	typed := strings.TrimSpace(row.Values["url"])
	shown := shorten(tidy(typed), 80)
	if !strings.Contains(typed, "://") {
		// The host reads a setting without a scheme as a bare host name, so a path in
		// it would make the address the plugin asks differ from the one it may reach.
		if strings.Contains(typed, "/") {
			return indexer{}, fmt.Errorf("write the address %q with https:// in front", shown)
		}
		typed = "https://" + typed
	}
	u, err := url.Parse(typed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return indexer{}, fmt.Errorf("%q is not a web address; it looks like https://indexer.example", shown)
	}
	path := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(path, "/api") {
		path += "/api"
	}
	x := indexer{id: row.ID, name: row.Name, key: strings.TrimSpace(row.Values["key"]),
		api: u.Scheme + "://" + u.Host + path}
	if x.name == "" {
		x.name = u.Hostname()
	}
	return x, nil
}

// validGroup accepts the names RFC 5536 section 3.1.4 allows: components of letters,
// digits, "+", "-" and "_", joined by dots.
func validGroup(name string) bool {
	if name == "" || len(name) > 128 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, c := range []byte(name) {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '+', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return !strings.Contains(name, "..")
}
