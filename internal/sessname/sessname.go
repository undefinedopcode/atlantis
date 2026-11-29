// Package sessname generates short, friendly adjective-animal names
// for remote terminal sessions, e.g. "brisk-otter".
//
// Names are meant to be unique among *live* sessions, not globally:
// use Unique with a callback that reports which names are taken.
package sessname

import (
	"errors"
	"math/rand/v2"
	"strconv"
)

// Separator joins the words of a name.
const Separator = "-"

// ErrExhausted is returned by Unique if no free name could be found,
// even with a numeric suffix.
var ErrExhausted = errors.New("sessname: no free name found")

// Name returns a random adjective-animal name. Safe for concurrent use.
func Name() string {
	return adjectives[rand.IntN(len(adjectives))] + Separator +
		animals[rand.IntN(len(animals))]
}

// Unique returns a name for which taken reports false.
//
// It tries random two-word names first. With a few dozen live sessions
// out of ~25,000 combinations that almost always succeeds first time.
// If it keeps colliding (a very crowded or very unlucky namespace), it
// falls back to a numeric suffix: "brisk-otter-2", "brisk-otter-3", ...
func Unique(taken func(name string) bool) (string, error) {
	const randomAttempts = 64
	const suffixAttempts = 1000

	for range randomAttempts {
		if n := Name(); !taken(n) {
			return n, nil
		}
	}
	base := Name()
	for i := 2; i < 2+suffixAttempts; i++ {
		if n := base + Separator + strconv.Itoa(i); !taken(n) {
			return n, nil
		}
	}
	return "", ErrExhausted
}

// Combinations reports how many distinct two-word names exist.
func Combinations() int { return len(adjectives) * len(animals) }
