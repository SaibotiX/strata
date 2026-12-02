package gemini

// What a Gemini server answers: one status line, "a two digit status code, possibly
// followed some additional information", then for a success the content until the server
// closes (protocol specification 0.24.1, "Responses").

import (
	"errors"
	"fmt"
	"mime"
	"strings"
)

const (
	// maxHeader is the longest status line read. Today's specification names no bound;
	// the one of 2020 allowed 1024 bytes behind the status, and this is twice that.
	maxHeader = 2048
	// maxBody is the most that is read of a capsule's answer to a search, far more than a
	// page of results needs.
	maxBody = 512 << 10
)

// reply is a status line.
type reply struct {
	status int
	meta   string // what follows the status, as it came: a media type, an address, words
}

// The status codes strata tells apart (protocol specification, "Status codes"). An
// undefined one is read "per the default action of the initial digit".
const (
	statusSlowDown = 44
	statusNotFound = 51
	statusGone     = 52
	statusRefused  = 53
	statusBad      = 59
)

// kind is the first digit of the status: 1 input, 2 success, 3 redirect, 4 temporary
// failure, 5 permanent failure, 6 client certificate.
func (r reply) kind() int { return r.status / 10 }

// said is the status line for a trace or a failure: the code and what the server wrote
// behind it, cleaned and cut.
func (r reply) said() string {
	if words := clean(r.meta, 160); words != "" {
		return fmt.Sprintf("%d %s", r.status, words)
	}
	return fmt.Sprint(r.status)
}

// errNoGemini is the failure of an answer that is no Gemini status line.
var errNoGemini = errors.New("did not answer as a Gemini server does")

// parseHeader reads a status line without its line end. A code below 10 or above 69 is
// rejected, as the specification demands of a client.
func parseHeader(line []byte) (reply, error) {
	if len(line) < 2 || !digit(line[0]) || !digit(line[1]) {
		return reply{}, errNoGemini
	}
	r := reply{status: int(line[0]-'0')*10 + int(line[1]-'0')}
	switch {
	case len(line) == 2:
	case line[2] == ' ':
		r.meta = strings.ToValidUTF8(string(line[3:]), "�")
	default: // a third digit, as HTTP has, or anything else
		return reply{}, errNoGemini
	}
	if r.status < 10 || r.status > 69 {
		return reply{}, fmt.Errorf("answered with the status %d, which Gemini does not have", r.status)
	}
	return r, nil
}

func digit(c byte) bool { return '0' <= c && c <= '9' }

// refusal says in words what an answer means that is neither a file, a "no", a redirect
// nor a wish for quiet. It completes "<who> …".
func (r reply) refusal() string {
	switch {
	case r.kind() == 1:
		return fmt.Sprintf("asks for input (%s): it is a form, not a file", r.said())
	case r.kind() == 6:
		return fmt.Sprintf("wants a client certificate (%s), and strata never makes one", r.said())
	case r.status == statusRefused:
		return fmt.Sprintf("does not answer for that host (%s)", r.said())
	case r.status == statusBad:
		return fmt.Sprintf("could not read the request (%s)", r.said())
	case r.status == 41:
		return fmt.Sprintf("is overloaded or being maintained (%s)", r.said())
	case r.status == 42:
		return fmt.Sprintf("broke while making its answer (%s)", r.said())
	case r.status == 43:
		return fmt.Sprintf("could not get the answer from the server behind it (%s)", r.said())
	case r.kind() == 4:
		return fmt.Sprintf("cannot answer right now (%s)", r.said())
	}
	return fmt.Sprintf("refuses to answer (%s)", r.said())
}

// text returns the body of a success as UTF-8, or says why it is no text strata reads.
// "When a text/* MIME type is indicated without a specified character set, clients SHOULD
// assume the character set to be UTF-8" (protocol specification, "Success").
func (r reply) text(body []byte) (string, error) {
	kind, params, err := mime.ParseMediaType(r.meta)
	if err != nil || kind != "text/gemini" {
		return "", fmt.Errorf("answered with %s, not with a Gemini page of results", r.said())
	}
	switch charset := strings.ToLower(params["charset"]); charset {
	case "", "utf-8", "utf8", "us-ascii":
		return strings.ToValidUTF8(string(body), "�"), nil
	case "iso-8859-1", "latin1":
		runes := make([]rune, len(body))
		for i, b := range body {
			runes[i] = rune(b)
		}
		return string(runes), nil
	default:
		return "", fmt.Errorf("answered in a character set strata does not read (%s)", clean(charset, 40))
	}
}
