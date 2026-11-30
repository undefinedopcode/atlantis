// Package tmuximport reads a tmux session, its windows, their layouts and
// their panes, for rebuilding it as a Rex session (atlantis import tmux).
//
// tmux lays a window out as a tree of cells, each split into any number of
// side-by-side ({}) or stacked ([]) children; Rex splits in two. A cell of
// n children becomes "the first | the rest", the ratio the first's share
// of the cell, so the panes come out the same sizes.
//
// Two layout formats are read: the classic "a3f2,160x48,0,0{80x48,0,0,1,
// 79x48,81,0,2}", and the JSON tmux's development builds (next-3.9) give,
// {"V":2,"L":{"t":"h"|"v"|"p","w":…,"h":…,"c":[…],"I":"%3"}}.
package tmuximport

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// Node is a layout cell: a pane, or a split of Kids side by side
// (Horizontal) or stacked.
type Node struct {
	W, H       int
	Pane       string // "%3", for a pane
	Horizontal bool
	Kids       []*Node
}

// ParseLayout reads a window_layout, in either format.
func ParseLayout(s string) (*Node, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "{") {
		return parseJSON(s)
	}
	i := strings.IndexByte(s, ',')
	if i < 0 {
		return nil, fmt.Errorf("layout %q: no checksum", s)
	}
	p := &classic{s: s, i: i + 1}
	n, err := p.cell()
	if err != nil {
		return nil, fmt.Errorf("layout %q: %w", s, err)
	}
	if p.i != len(s) {
		return nil, fmt.Errorf("layout %q: extra text at %d", s, p.i)
	}
	return n, nil
}

type classic struct {
	s string
	i int
}

func (p *classic) num() (int, error) {
	start := p.i
	for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
		p.i++
	}
	if start == p.i {
		return 0, fmt.Errorf("a number expected at %d", start)
	}
	return strconv.Atoi(p.s[start:p.i])
}

func (p *classic) expect(c byte) error {
	if p.i >= len(p.s) || p.s[p.i] != c {
		return fmt.Errorf("%q expected at %d", c, p.i)
	}
	p.i++
	return nil
}

// cell: WxH,X,Y then ",ID" (a pane), "{…}" or "[…]".
func (p *classic) cell() (*Node, error) {
	n := &Node{}
	var err error
	if n.W, err = p.num(); err != nil {
		return nil, err
	}
	if err = p.expect('x'); err != nil {
		return nil, err
	}
	if n.H, err = p.num(); err != nil {
		return nil, err
	}
	for range 2 { // X and Y
		if err = p.expect(','); err != nil {
			return nil, err
		}
		if _, err = p.num(); err != nil {
			return nil, err
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == '{' || p.s[p.i] == '[') {
		open := p.s[p.i]
		close := byte('}')
		if open == '[' {
			close = ']'
		}
		n.Horizontal = open == '{'
		p.i++
		for {
			kid, err := p.cell()
			if err != nil {
				return nil, err
			}
			n.Kids = append(n.Kids, kid)
			if p.i < len(p.s) && p.s[p.i] == ',' {
				p.i++
				continue
			}
			if err := p.expect(close); err != nil {
				return nil, err
			}
			return n, nil
		}
	}
	if err = p.expect(','); err != nil {
		return nil, err
	}
	id, err := p.num()
	if err != nil {
		return nil, err
	}
	n.Pane = "%" + strconv.Itoa(id)
	return n, nil
}

type jsonCell struct {
	T string      `json:"t"`
	W int         `json:"w"`
	H int         `json:"h"`
	C []*jsonCell `json:"c"`
	I string      `json:"I"` // the pane's id, "%3"
	// The pane's index. Declared so "i" doesn't land in I: Go matches
	// names regardless of case unless one matches exactly.
	Index int `json:"i"`
}

func parseJSON(s string) (*Node, error) {
	var doc struct {
		L *jsonCell `json:"L"`
	}
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		return nil, fmt.Errorf("layout: %w", err)
	}
	if doc.L == nil {
		return nil, errors.New("layout: no cells")
	}
	var conv func(c *jsonCell) (*Node, error)
	conv = func(c *jsonCell) (*Node, error) {
		n := &Node{W: c.W, H: c.H}
		switch c.T {
		case "p":
			if c.I == "" {
				return nil, errors.New("layout: a pane with no id")
			}
			n.Pane = c.I
		case "h", "v":
			n.Horizontal = c.T == "h"
			for _, k := range c.C {
				kid, err := conv(k)
				if err != nil {
					return nil, err
				}
				n.Kids = append(n.Kids, kid)
			}
			if len(n.Kids) == 0 {
				return nil, errors.New("layout: a split with no cells")
			}
		default:
			return nil, fmt.Errorf("layout: a cell of type %q", c.T)
		}
		return n, nil
	}
	return conv(doc.L)
}

// Panes: the layout's panes, in order (left to right, top to bottom).
func (n *Node) Panes() []string {
	if n.Pane != "" {
		return []string{n.Pane}
	}
	var out []string
	for _, k := range n.Kids {
		out = append(out, k.Panes()...)
	}
	return out
}

// Rex is the layout as a Rex layout node: {"block": block(pane)} for a
// pane, {"split": {direction, ratio, before, after}} for a split.
func (n *Node) Rex(block func(pane string) map[string]any) map[string]any {
	if n.Pane != "" {
		return map[string]any{"block": block(n.Pane)}
	}
	if len(n.Kids) == 1 {
		return n.Kids[0].Rex(block)
	}
	size := func(k *Node) int {
		if n.Horizontal {
			return k.W
		}
		return k.H
	}
	total := 0
	for _, k := range n.Kids {
		total += size(k)
	}
	ratio := 0.5
	if total > 0 {
		ratio = float64(int(float64(size(n.Kids[0]))/float64(total)*10000+0.5)) / 10000
	}
	rest := &Node{W: n.W, H: n.H, Horizontal: n.Horizontal, Kids: n.Kids[1:]}
	dir := "vertical"
	if n.Horizontal {
		dir = "horizontal"
	}
	return map[string]any{"split": map[string]any{
		"direction": dir, "ratio": ratio,
		"before": n.Kids[0].Rex(block), "after": rest.Rex(block),
	}}
}

// Tmux runs tmux against one server: Args are its server flags ("-L",
// "name" or "-S", path), none for the default one.
type Tmux struct {
	Args []string
}

func (t Tmux) run(args ...string) (string, error) {
	cmd := exec.Command("tmux", append(append([]string{}, t.Args...), args...)...)
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			return "", fmt.Errorf("tmux %s: %s", args[0], strings.TrimSpace(string(ee.Stderr)))
		}
		return "", fmt.Errorf("tmux %s: %w", args[0], err)
	}
	return string(out), nil
}

// fields runs a list command with a format of tab-separated fields.
func (t Tmux) fields(n int, args ...string) ([][]string, error) {
	out, err := t.run(args...)
	if err != nil {
		return nil, err
	}
	var rows [][]string
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line == "" {
			continue
		}
		f := strings.SplitN(line, "\t", n)
		if len(f) != n {
			return nil, fmt.Errorf("tmux %s: unexpected output %q", args[0], line)
		}
		rows = append(rows, f)
	}
	return rows, nil
}

// Sessions: the server's sessions' names.
func (t Tmux) Sessions() ([]string, error) {
	rows, err := t.fields(1, "list-sessions", "-F", "#{session_name}")
	if err != nil {
		return nil, err
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r[0]
	}
	return out, nil
}

// Window is one of a session's windows.
type Window struct {
	ID, Name string
	Layout   *Node
	Active   bool
}

// Windows: the session's windows, in order.
func (t Tmux) Windows(session string) ([]Window, error) {
	rows, err := t.fields(4, "list-windows", "-t", "="+session, "-F",
		"#{window_id}\t#{window_active}\t#{window_name}\t#{window_layout}")
	if err != nil {
		return nil, err
	}
	var out []Window
	for _, r := range rows {
		layout, err := ParseLayout(r[3])
		if err != nil {
			return nil, fmt.Errorf("window %s: %w", r[2], err)
		}
		out = append(out, Window{ID: r[0], Active: r[1] == "1", Name: r[2], Layout: layout})
	}
	return out, nil
}

// Pane is one of a session's panes.
type Pane struct {
	ID      string // "%3"
	Pid     int    // its first process (the shell, usually)
	TTY     string
	Cwd     string
	Command string // the foreground program's name
}

// Panes: the session's panes, by id.
func (t Tmux) Panes(session string) (map[string]Pane, error) {
	rows, err := t.fields(5, "list-panes", "-s", "-t", "="+session, "-F",
		"#{pane_id}\t#{pane_pid}\t#{pane_tty}\t#{pane_current_command}\t#{pane_current_path}")
	if err != nil {
		return nil, err
	}
	out := map[string]Pane{}
	for _, r := range rows {
		pid, _ := strconv.Atoi(r[1])
		out[r[0]] = Pane{ID: r[0], Pid: pid, TTY: r[2], Command: r[3], Cwd: r[4]}
	}
	return out, nil
}

// Capture: a pane's history and screen, with its colours and styles (-e)
// and wrapped lines joined (-J).
func (t Tmux) Capture(pane string) ([]byte, error) {
	out, err := t.run("capture-pane", "-p", "-e", "-J", "-S", "-", "-t", pane)
	return []byte(out), err
}

// Kill ends the session.
func (t Tmux) Kill(session string) error {
	_, err := t.run("kill-session", "-t", "="+session)
	return err
}
