package sessname

import (
	"regexp"
	"strings"
	"testing"
)

var wordRE = regexp.MustCompile(`^[a-z]{3,6}$`)

func checkList(t *testing.T, name string, list []string, seen map[string]string) {
	t.Helper()
	for _, w := range list {
		if !wordRE.MatchString(w) {
			t.Errorf("%s: %q must be 3-6 lowercase letters", name, w)
		}
		if prev, ok := seen[w]; ok {
			t.Errorf("%s: %q duplicated (also in %s)", name, w, prev)
		}
		seen[w] = name
	}
}

func TestWordLists(t *testing.T) {
	seen := map[string]string{}
	checkList(t, "adjectives", adjectives, seen)
	checkList(t, "animals", animals, seen)

	if len(adjectives) < 150 || len(animals) < 80 {
		t.Errorf("lists too small: %d adjectives, %d animals", len(adjectives), len(animals))
	}
	t.Logf("%d adjectives x %d animals = %d names", len(adjectives), len(animals), Combinations())
}

func TestName(t *testing.T) {
	for range 1000 {
		n := Name()
		parts := strings.Split(n, Separator)
		if len(parts) != 2 || !wordRE.MatchString(parts[0]) || !wordRE.MatchString(parts[1]) {
			t.Fatalf("bad name %q", n)
		}
	}
}

func TestUniqueAvoidsTaken(t *testing.T) {
	live := map[string]bool{}
	for range 500 {
		n, err := Unique(func(s string) bool { return live[s] })
		if err != nil {
			t.Fatal(err)
		}
		if live[n] {
			t.Fatalf("Unique returned taken name %q", n)
		}
		live[n] = true
	}
}

func TestUniqueFallsBackToSuffix(t *testing.T) {
	// Every plain two-word name is taken: must fall back to a suffix.
	n, err := Unique(func(s string) bool { return strings.Count(s, Separator) == 1 })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(n, "-2") {
		t.Fatalf("expected -2 suffix, got %q", n)
	}
}

func TestUniqueExhausted(t *testing.T) {
	if _, err := Unique(func(string) bool { return true }); err != ErrExhausted {
		t.Fatalf("expected ErrExhausted, got %v", err)
	}
}
