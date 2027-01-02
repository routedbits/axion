package config

import (
	"strconv"
	"strings"
)

// maxShown is how long a value in an error may be. No mistake is easier to find in a longer
// one, and it may be a key that somebody has pasted at the wrong place.
const maxShown = 80

// short is an error that leaves out long values.
type short struct {
	text string
	error
}

func (s short) Error() string { return s.text }
func (s short) Unwrap() error { return s.error }

// shorten takes values out of an error that are long or have several lines.
func shorten(err error, values ...string) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	for _, v := range values {
		if len(v) > maxShown || strings.Contains(v, "\n") {
			text = strings.ReplaceAll(strings.ReplaceAll(text, strconv.Quote(v), "..."), v, "...")
		}
	}
	if text == err.Error() {
		return err
	}
	return short{text, err}
}
