package sdk

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ReachKind is the kind of destination a reach entry allows.
type ReachKind string

const (
	// ReachHost allows one named host, or with a leading "*." every host under a name.
	ReachHost ReachKind = "host"
	// ReachPublic allows any address out on the internet, never this computer or its
	// local network.
	ReachPublic ReachKind = "public"
	// ReachLocal allows a program on this computer, by port.
	ReachLocal ReachKind = "local"
	// ReachSetting allows the host the user entered in a settings field, wherever it is:
	// a user may well point a network at a server in their own home.
	ReachSetting ReachKind = "setting"
	// ReachText allows no connection. It lets the plugin look up the text records the
	// domain name system holds (Host.LookupTXT) for the names that begin with one label.
	ReachText ReachKind = "txt"
)

// ReachRule is one parsed entry of Manifest.Reach.
type ReachRule struct {
	Kind ReachKind
	// Packets says that the rule allows single packets (UDP, Host.Packets) and no
	// connection: its entry begins with "udp:". A rule allows the one or the other.
	Packets bool
	// Host is the host name of a ReachHost rule; a leading "*." matches every subdomain.
	Host string
	// Port is the allowed port; 0 allows every port.
	Port int
	// SourceKind and Field name the settings field of a ReachSetting rule. SourceKind
	// is empty for a field of the network itself.
	SourceKind, Field string
	// Label is the first label of the names a ReachText rule lets be looked up.
	Label string
}

// ParseReach parses one entry of Manifest.Reach. The forms are:
//
//	example.org:443        one host and port
//	*.example.org:443      every host under a name
//	example.org:*          one host, any port
//	public:443             any public address on a port ("public" alone: any port)
//	local:9481             a program on this computer
//	setting:host           the host in the network's own field "host"
//	setting:server.host    the host in field "host" of every "server" row
//	txt:_atproto           the text records of every name that begins with "_atproto."
//	udp:public:6881        single packets (UDP) in place of connections: "udp:" before
//	                       any form above but "txt:"
//
// A setting may hold a bare host or "host:port", each also with a path behind it, or a URL;
// the rule allows that host on any port. A host name the user types there in other letters
// than ASCII reaches the plugin in its "xn--" form: the core keeps it so, and one name then
// has one spelling in requests, in these rules and in a copy's locator. Only ReachSetting
// and ReachLocal ever allow addresses on this computer or its local network.
//
// A "txt" entry names a label that begins with an underscore, as the labels do under which
// a protocol keeps its own records beside a host's name (RFC 8552). It opens no connection
// and no other record: the text records of a host's own name are not a plugin's to read.
//
// An entry allows connections (Host.Dial, Host.Fetch) or, with "udp:" before it, the
// packets of Host.Packets, never both: a plugin that needs both of one host lists it twice.
func ParseReach(entry string) (ReachRule, error) {
	fail := func(why string) (ReachRule, error) {
		return ReachRule{}, fmt.Errorf("reach entry %q: %s", entry, why)
	}
	if of, packets := strings.CutPrefix(entry, "udp:"); packets {
		rule, err := ParseReach(of)
		switch {
		case err != nil:
			return fail(strings.TrimPrefix(err.Error(), fmt.Sprintf("reach entry %q: ", of)))
		case rule.Kind == ReachText || rule.Packets:
			return fail("needs a destination for packets behind \"udp:\", as in udp:public:6881")
		}
		rule.Packets = true
		return rule, nil
	}
	head, rest, hasRest := strings.Cut(entry, ":")
	switch head {
	case "":
		return fail("is empty")
	case "public":
		if !hasRest {
			return ReachRule{Kind: ReachPublic}, nil
		}
		port, err := parsePort(rest)
		if err != nil {
			return fail(err.Error())
		}
		return ReachRule{Kind: ReachPublic, Port: port}, nil
	case "local":
		port, err := parsePort(rest)
		if err != nil || port == 0 {
			return fail("needs a port, as in local:9481")
		}
		return ReachRule{Kind: ReachLocal, Port: port}, nil
	case "setting":
		kind, field, dotted := strings.Cut(rest, ".")
		if !dotted {
			kind, field = "", rest
		}
		if !keyPattern.MatchString(field) || (dotted && !keyPattern.MatchString(kind)) {
			return fail("needs a field, as in setting:host or setting:server.host")
		}
		return ReachRule{Kind: ReachSetting, SourceKind: kind, Field: field}, nil
	case "txt":
		if !textLabel.MatchString(rest) {
			return fail("needs a label that begins with an underscore, as in txt:_atproto")
		}
		return ReachRule{Kind: ReachText, Label: rest}, nil
	}
	if !hasRest {
		return fail("needs a port, as in example.org:443 or example.org:*")
	}
	port, err := parsePort(rest)
	if err != nil {
		return fail(err.Error())
	}
	host := strings.ToLower(head)
	if name := strings.TrimPrefix(host, "*."); name == "" || strings.ContainsAny(name, "*/ ") {
		return fail("is not a host name")
	}
	return ReachRule{Kind: ReachHost, Host: host, Port: port}, nil
}

// textLabel is the label of a "txt" entry: an underscore, then what a host's label may hold.
var textLabel = regexp.MustCompile(`^_[a-z0-9]([a-z0-9-]{0,60}[a-z0-9])?$`)

func parsePort(text string) (int, error) {
	if text == "*" {
		return 0, nil
	}
	port, err := strconv.Atoi(text)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("port %q is not a number from 1 to 65535 or *", text)
	}
	return port, nil
}
