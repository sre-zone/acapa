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
	"encoding/hex"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

// maxBytes and maxElements keep the generic description of a layer within a readable size.
const (
	maxBytes    = 32
	maxElements = 64
	maxText     = 200
)

var (
	baseLayerType = reflect.TypeOf(layers.BaseLayer{})
	timeType      = reflect.TypeOf(time.Time{})
)

// words splits an identifier at word boundaries: SrcPort becomes "Src Port", ARPHardwareType "ARP Hardware Type".
func words(name string) string {
	runes := []rune(name)
	var b strings.Builder
	for i, r := range runes {
		afterUpper := i > 0 && unicode.IsUpper(runes[i-1])
		beforeLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
		if i > 0 && unicode.IsUpper(r) && (!afterUpper || beforeLower) {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// snake is words in lower case joined by underscores: SrcPort becomes "src_port".
func snake(name string) string {
	return strings.ToLower(strings.ReplaceAll(words(name), " ", "_"))
}

// leaf is a field node that carries a value but no byte range of its own.
func leaf(name, field, value string) *model.Node {
	return &model.Node{Name: name, Field: field, Value: value, Show: name + ": " + value}
}

// structFields describes the exported fields of a decoded layer as child nodes.
func structFields(v reflect.Value, abbr string) []*model.Node {
	for v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}
	var nodes []*model.Node
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		// BaseLayer repeats the layer's own bytes; unexported fields are decoder bookkeeping.
		if !f.IsExported() || f.Type == baseLayerType {
			continue
		}
		if node := fieldNode(words(f.Name), abbr+"."+snake(f.Name), v.Field(i)); node != nil {
			nodes = append(nodes, node)
		}
	}
	return nodes
}

// fieldNode describes one field. It returns nil for fields that carry nothing to show: false booleans, nil pointers, empty slices and empty strings.
func fieldNode(name, field string, v reflect.Value) *model.Node {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	switch {
	case v.Kind() == reflect.Struct && v.Type() != timeType:
		node := &model.Node{Name: name, Field: field}
		node.Children = structFields(v, field)
		return node
	case (v.Kind() == reflect.Slice || v.Kind() == reflect.Array) && v.Type().Elem().Kind() != reflect.Uint8:
		if v.Len() == 0 {
			return nil
		}
		node := &model.Node{Name: name, Field: field}
		for i := 0; i < v.Len() && i < maxElements; i++ {
			if child := fieldNode(fmt.Sprintf("%s [%d]", name, i), fmt.Sprintf("%s.%d", field, i), v.Index(i)); child != nil {
				node.Children = append(node.Children, child)
			}
		}
		if v.Len() > maxElements {
			node.Children = append(node.Children, leaf("Remaining", field+".more", fmt.Sprintf("%d more", v.Len()-maxElements)))
		}
		return node
	}
	if text := value(v); text != "" {
		return leaf(name, field, text)
	}
	return nil
}

// value formats one field for display. An empty result means the field carries nothing to show.
func value(v reflect.Value) string {
	switch x := v.Interface().(type) {
	case time.Time:
		if x.IsZero() {
			return ""
		}
		return x.UTC().Format(time.RFC3339Nano)
	case net.IP:
		if len(x) == 0 {
			return ""
		}
		return x.String()
	case net.HardwareAddr:
		return x.String()
	case layers.TCPPort:
		return strconv.Itoa(int(x))
	case layers.UDPPort:
		return strconv.Itoa(int(x))
	case layers.SCTPPort:
		return strconv.Itoa(int(x))
	case bool:
		if !x {
			return ""
		}
		return "true"
	case string:
		return printable(x)
	case fmt.Stringer:
		return printable(x.String())
	}
	if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
		return hexBytes(v.Bytes())
	}
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10)
	case reflect.Float32, reflect.Float64:
		return strconv.FormatFloat(v.Float(), 'f', -1, 64)
	}
	return printable(fmt.Sprint(v.Interface()))
}

// printable replaces control characters with dots and caps the length, so packet bytes cannot garble the tree.
func printable(s string) string {
	runes := []rune(strings.ToValidUTF8(s, "."))
	end := min(len(runes), maxText)
	var b strings.Builder
	for _, r := range runes[:end] {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('.')
		}
	}
	if len(runes) > maxText {
		fmt.Fprintf(&b, "… (%d characters)", len(runes))
	}
	return b.String()
}

func hexBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > maxBytes {
		return fmt.Sprintf("%s… (%d bytes)", hex.EncodeToString(b[:maxBytes]), len(b))
	}
	return hex.EncodeToString(b)
}
