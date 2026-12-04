package lua

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// atlantis: the scripts in _atlantis print what Rex's fork of this
// interpreter prints for them (Rex 1.0.2, rex do; the .rex files), and
// this copy must print the same. They cover the Lua 5.1 behaviour atlantis
// fixed here: multiple assignment, generic for, table.concat, gsub, gmatch,
// find, %f, string.char, %d of NaN and inf, how numbers print and parse,
// math.huge and math.random, and yielding inside pcall.
func TestAtlantisConformance(t *testing.T) {
	addr := regexp.MustCompile(`0x[0-9a-f]+`)
	for _, name := range []string{"conformance", "numbers"} {
		t.Run(name, func(t *testing.T) {
			src, err := os.ReadFile(filepath.Join("_atlantis", name+".lua"))
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join("_atlantis", name+".rex"))
			if err != nil {
				t.Fatal(err)
			}
			L := NewState()
			defer L.Close()
			var out strings.Builder
			L.SetGlobal("print", L.NewFunction(func(L *LState) int {
				for i := 1; i <= L.GetTop(); i++ {
					if i > 1 {
						out.WriteByte('\t')
					}
					out.WriteString(L.ToStringMeta(L.Get(i)).String())
				}
				out.WriteByte('\n')
				return 0
			}))
			fn, err := L.Load(strings.NewReader(string(src)), "@"+name+".lua")
			if err != nil {
				t.Fatal(err)
			}
			L.Push(fn)
			if err := L.PCall(0, 0, nil); err != nil {
				t.Fatal(err)
			}
			got := strings.Split(addr.ReplaceAllString(out.String(), "ADDR"), "\n")
			exp := strings.Split(addr.ReplaceAllString(string(want), "ADDR"), "\n")
			for i := 0; i < len(got) || i < len(exp); i++ {
				var g, e string
				if i < len(got) {
					g = got[i]
				}
				if i < len(exp) {
					e = exp[i]
				}
				if g != e {
					t.Errorf("line %d:\n got %s\nwant %s", i+1, g, e)
				}
			}
		})
	}
}

// Multiple assignment reads every value before it assigns any.
func TestAtlantisAssignment(t *testing.T) {
	L := NewState()
	defer L.Close()
	err := L.DoString(`
		local a, b = 1, 2; a, b = b, a; assert(a == 2 and b == 1)
		local x, y, z = 1, 2, 3; x, y, z = z, x, y; assert(x == 3 and y == 1 and z == 2)
		local t, d, f = {}, "e", 1; f, t.d = f, d; assert(f == 1 and t.d == "e")
		local i = 1; i, t[i] = i + 1, 20; assert(i == 2 and t[1] == 20)
		g1, g2 = 1, 2; g1, g2 = g2, g1; assert(g1 == 2 and g2 == 1)
		local u, v = 1, 2; (function() u, v = v, u end)(); assert(u == 2 and v == 1)
		local function three() return 1, 2, 3 end
		local p, q, r = 0, 0, 0; local s = {}; p, s.x, q, r = three(); assert(p == 1 and s.x == 2 and q == 3 and r == nil)
		local n = 0; for k, v in next, {1, 2} do n = n + k end; assert(n == 3)
	`)
	if err != nil {
		t.Fatal(err)
	}
}
