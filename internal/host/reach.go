package host

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"github.com/SaibotiX/strata/sdk"
)

// Reach is the permission list of one plugin: the Reach of its manifest, parsed. It decides
// by name and port. Whether a name leads out on the internet is known only once it is
// looked up, and is decided where the connection is opened.
//
// The fake host of sdk/sdktest asks the same Reach, so that a plugin which contacts more
// than its manifest lists fails in its tests and not first in front of a user.
type Reach struct {
	manifest sdk.Manifest
	rules    []sdk.ReachRule
}

// NewReach parses the Reach list of a manifest.
func NewReach(m sdk.Manifest) (Reach, error) {
	r := Reach{manifest: m}
	for _, entry := range m.Reach {
		rule, err := sdk.ParseReach(entry)
		if err != nil {
			return Reach{}, err
		}
		r.rules = append(r.rules, rule)
	}
	return r, nil
}

// errForbidden marks a destination the manifest does not allow. It is the plugin's fault,
// not the network's, so it is not an ErrUnreachable.
var errForbidden = errors.New("not allowed")

// Admit decides whether the plugin may contact host:port while its settings are s. local
// says that the host may be on this computer or its local network. The error is the one
// the plugin gets.
func (r Reach) Admit(s sdk.Settings, host string, port int) (local bool, err error) {
	return r.admit(s, host, port, false)
}

// AdmitPackets is Admit for the packets a plugin sends (sdk.Host.Packets): the entries of
// the manifest that begin with "udp:" decide, and no other.
func (r Reach) AdmitPackets(s sdk.Settings, host string, port int) (local bool, err error) {
	return r.admit(s, host, port, true)
}

func (r Reach) admit(s sdk.Settings, host string, port int, packets bool) (local bool, err error) {
	allowed, local := r.permit(s, host, port, packets)
	if !allowed {
		what := "contact"
		if packets {
			what = "send packets to"
		}
		return false, fmt.Errorf("%w: the %s plugin may not %s %s, its manifest does not list it",
			errForbidden, r.manifest.ID, what, net.JoinHostPort(host, fmt.Sprint(port)))
	}
	if !local && writtenLocal(host) {
		return false, r.tooNear(host)
	}
	return local, nil
}

// AnyPublic reports whether the manifest lets the plugin contact every public host on
// port: by connections, or with packets set by packets. Such a plugin is handed addresses
// by others (a link, what an index names, the members a node lists), and where one of them
// leads is not the plugin's to know: a refusal of one that is not out on the internet is
// then an answer it gets, not a step beyond its manifest.
func (r Reach) AnyPublic(port int, packets bool) bool {
	for _, rule := range r.rules {
		if rule.Kind == sdk.ReachPublic && rule.Packets == packets && (rule.Port == 0 || rule.Port == port) {
			return true
		}
	}
	return false
}

// AdmitText decides whether the plugin may look up the text records of name, and returns
// the name as it is asked: in lower case, in ASCII, without a dot at its end. The name is
// a label the manifest lists ("txt:_atproto") and behind it the name of a host: at least
// two labels, no address, nothing a resolver would look for on this computer. listed says
// whether the manifest lists the label at all: where it does not, the plugin asked for
// more than it declared, and where it does, the rest of the name is somebody else's text.
func (r Reach) AdmitText(name string) (asked string, listed bool, err error) {
	asked = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	label, of, _ := strings.Cut(asked, ".")
	for _, rule := range r.rules {
		listed = listed || rule.Kind == sdk.ReachText && rule.Label == label
	}
	if !listed {
		return "", false, fmt.Errorf("%w: the %s plugin may not look up the text records of %q, its manifest does not list them",
			errForbidden, r.manifest.ID, name)
	}
	host := of
	if ascii, err := idna.Lookup.ToASCII(of); err == nil {
		host = ascii
	}
	if _, notAddress := netip.ParseAddr(host); notAddress == nil || !hostName.MatchString(host) ||
		len(label)+1+len(host) > 253 || strings.HasSuffix("."+host, ".localhost") {
		return "", true, fmt.Errorf("%q is not the name of a host out on the internet, so no text records are looked up for it", of)
	}
	return label + "." + host, true, nil
}

// hostName is a host's name of two labels or more, as it is looked up.
var hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// TooNear is tooNear for the fake host of the test kit, which refuses in the same words.
func (r Reach) TooNear(host string) error { return r.tooNear(host) }

// tooNear is the refusal of a destination that is not out on the internet.
func (r Reach) tooNear(host string) error {
	return fmt.Errorf("%w: %s is on this computer or its local network, which the %s plugin may not reach",
		errForbidden, host, r.manifest.ID)
}

// writtenLocal reports whether a host is not out on the internet by the way it is written
// alone: "localhost", or an address that is not public.
func writtenLocal(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && !IsPublic(ip)
}

// permit applies the rules for connections, or with packets set those for packets: whether
// host:port is listed, and whether that host may be on this computer or its local network.
func (r Reach) permit(s sdk.Settings, host string, port int, packets bool) (allowed, local bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, rule := range r.rules {
		if rule.Packets != packets || (rule.Port != 0 && rule.Port != port) {
			continue
		}
		switch rule.Kind {
		case sdk.ReachPublic:
			allowed = true
		case sdk.ReachHost:
			if suffix, wild := strings.CutPrefix(rule.Host, "*."); wild {
				allowed = allowed || strings.HasSuffix(host, "."+suffix)
			} else {
				allowed = allowed || host == rule.Host
			}
		case sdk.ReachLocal:
			if isLoopbackName(host) {
				allowed, local = true, true
			}
		case sdk.ReachSetting:
			for _, entry := range settingValues(r.manifest, s, rule) {
				if named := Named(entry.value); named != "" && named == host {
					allowed = true
					// An address the user typed may be anywhere, their own home included.
					// One the plugin filled in is the plugin's choice: it must be out on the
					// internet, or covered by a "local:" grant the user saw and approved.
					local = local || entry.typed
				}
			}
		}
	}
	return allowed, local
}

func isLoopbackName(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// setting is the value of a settings field and whether the user typed it, as opposed to
// the plugin's manifest having filled it in.
type setting struct {
	value string
	typed bool
}

// settingValues returns the current values of the field a ReachSetting rule names.
func settingValues(m sdk.Manifest, s sdk.Settings, rule sdk.ReachRule) []setting {
	if rule.SourceKind == "" {
		value := s.Values[rule.Field]
		return []setting{{value, value != fieldDefault(m.Settings, rule.Field)}}
	}
	kind, _ := m.Kind(rule.SourceKind)
	var values []setting
	for _, row := range s.Of(rule.SourceKind) {
		filledIn := fieldDefault(kind.Fields, rule.Field)
		for _, shipped := range kind.Defaults {
			if v, ok := shipped.Values[rule.Field]; ok && shipped.ID == row.ID {
				filledIn = v
			}
		}
		value := row.Values[rule.Field]
		values = append(values, setting{value, value != filledIn})
	}
	return values
}

func fieldDefault(fields []sdk.Field, key string) string {
	for _, f := range fields {
		if f.Key == key {
			return f.Default
		}
	}
	return ""
}

// Named extracts the host from the value of a settings field: a bare host, "host:port",
// either with a path behind it, or a URL. It returns "" when the value names none.
func Named(value string) string {
	return strings.ToLower(strings.TrimSuffix(written(value), "."))
}

// written returns the host in the value of a settings field as it stands there.
func written(value string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil {
			return ""
		}
		return u.Hostname()
	}
	// People leave the "https://" out and keep the rest: "example.org/api".
	if end := strings.IndexAny(value, "/?#"); end >= 0 {
		value = value[:end]
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.Trim(value, "[]")
}

// ASCII returns the value of a settings field with the host in it written as names are
// looked up and compared: a name in other letters than ASCII in its "xn--" form, so
// "café.example" as "xn--caf-dma.example". Whatever stands around the host stays as it
// was typed, and so does a value whose host is ASCII already or that names none.
//
// The core keeps such a field in this form. A plugin, the reach rules, the resolver and a
// copy's locator then all see one spelling of one name.
func ASCII(value string) (string, error) {
	name := written(value)
	if strings.IndexFunc(name, func(r rune) bool { return r >= utf8.RuneSelf }) < 0 {
		return value, nil
	}
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil {
		return "", fmt.Errorf("%q is not a name a host can have", name)
	}
	// The host is the last thing before the path: a login stands ahead of it, and the
	// port behind it is digits.
	start, end := 0, len(value)
	if i := strings.Index(value, "://"); i >= 0 {
		start = i + len("://")
	}
	if i := strings.IndexAny(value[start:], "/?#"); i >= 0 {
		end = start + i
	}
	at := strings.LastIndex(value[:end], name)
	if at < 0 {
		return "", fmt.Errorf("the host name %q is written in %%-codes: type it in its own letters", name)
	}
	return value[:at] + ascii + value[at+len(name):], nil
}
