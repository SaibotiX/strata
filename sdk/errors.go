package sdk

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The classes of failure the core tells apart. A plugin wraps the one that fits:
//
//	return fmt.Errorf("%w: news.example.com answered 481", sdk.ErrAuth)
//
// Any other error is a plain failure.
var (
	// ErrUnsupported: the network cannot answer this kind of question.
	ErrUnsupported = errors.New("this network cannot answer that kind of question")
	// ErrNotReady: settings are missing or unusable.
	ErrNotReady = errors.New("this network is not set up")
	// ErrAuth: the login was refused.
	ErrAuth = errors.New("the login was refused")
	// ErrUnreachable: the network or source did not answer at all.
	ErrUnreachable = errors.New("could not be reached")
	// ErrBusy: the network asked strata to slow down. Make it with Busy.
	ErrBusy = errors.New("asked to slow down")
	// ErrPaced: strata itself does not ask again so soon. Nobody asked it to slow down and
	// nothing failed: it keeps to how often the network's own program asks. Make it with
	// Paced.
	ErrPaced = errors.New("is not asked again so soon")
)

type busyError struct {
	message    string
	retryAfter time.Duration
}

func (e *busyError) Error() string { return ErrBusy.Error() + ": " + e.message }
func (e *busyError) Unwrap() error { return ErrBusy }

// Busy returns an ErrBusy that says when asking again makes sense; 0 when unknown.
func Busy(retryAfter time.Duration, format string, args ...any) error {
	return &busyError{message: fmt.Sprintf(format, args...), retryAfter: retryAfter}
}

// RetryAfter returns how long a busy network asked strata to wait.
func RetryAfter(err error) (time.Duration, bool) {
	var busy *busyError
	if errors.As(err, &busy) && busy.retryAfter > 0 {
		return busy.retryAfter, true
	}
	return 0, false
}

type pacedError struct{ message string }

func (e *pacedError) Error() string { return e.message }
func (e *pacedError) Unwrap() error { return ErrPaced }

// Paced returns an ErrPaced: somebody is left alone because strata keeps the pace of the
// network's own program, as where a host answers one ping a minute or a node allows one
// address so many requests. The words are the whole sentence for people: who is left
// alone, why, and for how much longer. It is no wish of a server's, which Busy says, and
// the two are told apart wherever they are shown: a row that is merely not asked again
// has not failed "Test it", and a call that returns it does not rest the whole network,
// as one that returns Busy does.
func Paced(format string, args ...any) error {
	return &pacedError{message: fmt.Sprintf(format, args...)}
}

// Reason is the class of a failure as one word.
type Reason string

const (
	ReasonUnsupported Reason = "unsupported"
	ReasonNotReady    Reason = "setup"
	ReasonAuth        Reason = "auth"
	ReasonUnreachable Reason = "unreachable"
	ReasonBusy        Reason = "busy"
	ReasonPaced       Reason = "paced"
	ReasonTimeout     Reason = "timeout"
	ReasonFailed      Reason = "failed"
)

// ReasonOf classifies an error.
func ReasonOf(err error) Reason {
	switch {
	case errors.Is(err, ErrUnsupported):
		return ReasonUnsupported
	case errors.Is(err, ErrNotReady):
		return ReasonNotReady
	case errors.Is(err, ErrAuth):
		return ReasonAuth
	case errors.Is(err, ErrBusy):
		return ReasonBusy
	case errors.Is(err, ErrPaced):
		return ReasonPaced
	case errors.Is(err, ErrUnreachable):
		return ReasonUnreachable
	case errors.Is(err, context.DeadlineExceeded):
		return ReasonTimeout
	}
	// A connection whose deadline passed says so through this method, on every platform.
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return ReasonTimeout
	}
	return ReasonFailed
}

// WireError is how an error crosses the WebAssembly boundary.
type WireError struct {
	Reason     Reason `json:"reason"`
	Message    string `json:"message"`
	RetryAfter int64  `json:"retry_after_s,omitempty"`
}

// ToWire flattens an error for the wire.
func ToWire(err error) WireError {
	w := WireError{Reason: ReasonOf(err), Message: err.Error()}
	if wait, ok := RetryAfter(err); ok {
		w.RetryAfter = int64(wait / time.Second)
	}
	return w
}

// Err rebuilds an error that classifies the same way as the one that was flattened.
func (w WireError) Err() error {
	var class error
	switch w.Reason {
	case ReasonUnsupported:
		class = ErrUnsupported
	case ReasonNotReady:
		class = ErrNotReady
	case ReasonAuth:
		class = ErrAuth
	case ReasonUnreachable:
		class = ErrUnreachable
	case ReasonTimeout:
		class = context.DeadlineExceeded
	case ReasonPaced:
		class = ErrPaced
	case ReasonBusy:
		return &wiredError{message: w.Message, class: &busyError{retryAfter: time.Duration(w.RetryAfter) * time.Second}}
	default:
		return errors.New(w.Message)
	}
	return &wiredError{message: w.Message, class: class}
}

// wiredError keeps the original message while classifying like its class.
type wiredError struct {
	message string
	class   error
}

func (e *wiredError) Error() string { return e.message }
func (e *wiredError) Unwrap() error { return e.class }
