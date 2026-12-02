package core

import "errors"

// Errors a face can tell apart to choose its answer. Their text is written for people.
var (
	// ErrNoNetwork: no network has this id.
	ErrNoNetwork = errors.New("there is no such network")
	// ErrInvalid: what the user entered cannot be used. The message says why.
	ErrInvalid = errors.New("that cannot be used")
)
