/*
Copyright © 2026 Atom Pi <coder.atompi@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

package prototree

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files with the trees the code builds now")

// goldenCase is one packet whose protocol node is compared with a golden file: the node is the (nth + 1) one with
// the abbreviation.
type goldenCase struct {
	name string
	data []byte
	link layers.LinkType
	abbr string
	nth  int
}

// checkGolden builds the tree of every case and compares the nodes with the ones stored in testdata/<file>, one node
// per JSON line; with -update it stores the nodes instead.
func checkGolden(t *testing.T, file string, cases []goldenCase) {
	t.Helper()
	var out strings.Builder
	out.WriteString("{\n")
	for i, c := range cases {
		root := Build(c.data, frameOf(c.data), decode(c.data, c.link), nil)
		n := nodeWithAbbr(root, c.abbr, c.nth)
		if n == nil {
			t.Fatalf("%s: no %s node in the tree", c.name, c.abbr)
		}
		fmt.Fprintf(&out, "  %s: %s", quote(c.name), nodeLines(n, "  "))
		if i < len(cases)-1 {
			out.WriteString(",")
		}
		out.WriteString("\n")
	}
	out.WriteString("}\n")

	path := filepath.Join("testdata", file)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v (run the test with -update to create it)", path, err)
	}
	if string(stored) != out.String() {
		t.Errorf("the trees differ from %s (run with -update, then read the change)\n%s", path, firstDifference(string(stored), out.String()))
	}
}

// firstDifference shows the first line where two texts differ.
func firstDifference(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return fmt.Sprintf("line %d:\nwant %s\n got %s", i+1, a, b)
		}
	}
	return ""
}

// nodeLines renders a node as one line of JSON, its children one line each below it.
func nodeLines(n *model.Node, indent string) string {
	var b strings.Builder
	b.WriteString(`{"name":` + quote(n.Name))
	for _, member := range [][2]string{{"abbr", n.Abbr}, {"show", n.Show}, {"field", n.Field}, {"value", n.Value}} {
		if member[1] != "" {
			b.WriteString(`,"` + member[0] + `":` + quote(member[1]))
		}
	}
	fmt.Fprintf(&b, `,"offset":%d,"length":%d`, n.Offset, n.Length)
	if len(n.Children) == 0 {
		return b.String() + "}"
	}
	b.WriteString(`,"children":[` + "\n")
	for i, c := range n.Children {
		b.WriteString(indent + "  " + nodeLines(c, indent+"  "))
		if i < len(n.Children)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	return b.String() + indent + "]}"
}

func quote(s string) string {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		panic(err)
	}
	return strings.TrimSuffix(out.String(), "\n")
}

// nodeWithAbbr returns the node with the abbreviation, skipping the first nth nodes that have it, or nil.
func nodeWithAbbr(n *model.Node, abbr string, nth int) *model.Node {
	var find func(*model.Node) *model.Node
	find = func(n *model.Node) *model.Node {
		if n.Abbr == abbr {
			if nth == 0 {
				return n
			}
			nth--
		}
		for _, c := range n.Children {
			if found := find(c); found != nil {
				return found
			}
		}
		return nil
	}
	return find(n)
}
