package image

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	envHeader = "# GRUB Environment Block\n"
	envSize   = 1024 // GRUB never changes the size
)

// Env is the environment that GRUB keeps across boots.
type Env map[string]string

// ParseEnv reads an environment block.
func ParseEnv(b []byte) (Env, error) {
	body, ok := strings.CutPrefix(string(b), envHeader)
	if !ok || len(b) != envSize {
		return nil, errors.New("not a GRUB environment block")
	}
	env := Env{}
	for _, l := range strings.Split(body, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") {
			env[k] = v
		}
	}
	return env, nil
}

// Bytes returns the environment block. Values must be plain words.
func (e Env) Bytes() ([]byte, error) {
	keys := make([]string, 0, len(e))
	for k := range e {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	s := envHeader
	for _, k := range keys {
		if strings.ContainsAny(k+e[k], "\n\\=") {
			return nil, fmt.Errorf("cannot store %q in the GRUB environment", k)
		}
		s += k + "=" + e[k] + "\n"
	}
	if len(s) > envSize {
		return nil, errors.New("GRUB environment is full")
	}
	return []byte(s + strings.Repeat("#", envSize-len(s))), nil
}
