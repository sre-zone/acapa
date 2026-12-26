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

package intel

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Names of the libraries a library directory holds.
const (
	LibraryCountry   = "country"
	LibraryASN       = "asn"
	LibraryIoC       = "ioc"
	LibraryAllowlist = "allowlist"
	LibraryGeoIP     = "geoip"
)

// What became of a library when its directory was read.
const (
	LibraryReady   = "ready"   // loaded: its files gave entries
	LibraryMissing = "missing" // no file feeds it
	LibraryEmpty   = "empty"   // its files hold not one entry
	LibraryInvalid = "invalid" // a file could not be read or parsed; Error names it and says why
)

var libraryNames = []string{LibraryCountry, LibraryASN, LibraryIoC, LibraryAllowlist, LibraryGeoIP}

// maxLibraryFileBytes bounds what is read of one file of the library directory.
const maxLibraryFileBytes = 128 << 20

var errEmptyFile = errors.New("empty file")

// LibraryState is what became of one library when the library directory was read.
type LibraryState struct {
	Name    string
	State   string
	Files   []string // the files read for it, by name
	Entries int64    // indicators or networks its files gave; a MaxMind database says 0
	Error   string
	BuiltAt time.Time // of a MaxMind database: when it was built
}

// LibraryCounts are the sizes of the libraries, as the reports state them.
type LibraryCounts struct {
	IoCs      int64
	Allowlist int64
	GeoIP     int64
	MMDB      int64
}

// Libraries is what a library directory gave, indexed for lookups.
type Libraries struct {
	Dir       string
	IoCs      Matcher
	Allowlist Matcher
	Geo       GeoDB
	Counts    LibraryCounts
	States    []LibraryState // the libraries in the order of libraryNames
}

// LoadDir reads the libraries in dir for the reports of every capture to use:
//
//   - "*.mmdb": MaxMind databases, the country database and the ASN database, told apart by what they hold;
//   - "allowlist*": indicators to treat as benign; "geoip*": CIDR lines of country and ASN;
//   - any other file: an IoC list, and more than one adds up.
//
// Hidden files, directories and Markdown files are left alone. Where two databases hold the same kind the first by name is
// read. A library no file feeds is missing, one whose files hold nothing is empty, and one a file of which cannot be read
// or parsed is invalid; States says of each what became of it.
func LoadDir(dir string) Libraries {
	libs := Libraries{States: make([]LibraryState, len(libraryNames))}
	for i, name := range libraryNames {
		libs.States[i] = LibraryState{Name: name, State: LibraryMissing}
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	libs.Dir = dir
	libs.IoCs, libs.Allowlist, libs.Geo = NewMatcher(nil), NewMatcher(nil), NewGeoDB(nil)
	files, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			for i := range libs.States {
				libs.States[i].Error = err.Error()
			}
		}
		return libs
	}

	var (
		country, asn                   *MMDB
		iocFiles, allowFiles, geoFiles []string
	)
	for _, file := range files {
		name := file.Name()
		lower := strings.ToLower(name)
		if file.IsDir() || strings.HasPrefix(lower, ".") || strings.HasSuffix(lower, ".md") {
			continue
		}
		if !strings.HasSuffix(lower, ".mmdb") {
			switch {
			case strings.HasPrefix(lower, LibraryAllowlist):
				allowFiles = append(allowFiles, name)
			case strings.HasPrefix(lower, LibraryGeoIP):
				geoFiles = append(geoFiles, name)
			default:
				iocFiles = append(iocFiles, name)
			}
			continue
		}
		db, readErr := readMMDBFile(filepath.Join(dir, name))
		target := LibraryCountry
		switch {
		case db != nil && db.Kind() == "asn", db == nil && strings.Contains(lower, "asn"):
			target = LibraryASN
		}
		state := libs.state(target)
		if state.State == LibraryReady {
			continue
		}
		state.Files = append(state.Files, name)
		switch {
		case errors.Is(readErr, errEmptyFile):
			state.State = LibraryEmpty
		case readErr != nil:
			state.State, state.Error = LibraryInvalid, name+": "+readErr.Error()
		default:
			state.State, state.BuiltAt = LibraryReady, time.Unix(int64(db.Metadata().BuildEpoch), 0).UTC()
			if target == LibraryASN {
				asn = db
			} else {
				country = db
			}
		}
	}

	var iocs, allow []IoCInput
	seenIoC, seenAllow := map[string]bool{}, map[string]bool{}
	libs.readList(LibraryIoC, iocFiles, func(text string) (int, error) {
		return uniqueList(text, seenIoC, &iocs)
	})
	libs.readList(LibraryAllowlist, allowFiles, func(text string) (int, error) {
		return uniqueList(text, seenAllow, &allow)
	})
	var geo []GeoEntry
	libs.readList(LibraryGeoIP, geoFiles, func(text string) (int, error) {
		entries, _ := ParseGeoIP(text)
		geo = append(geo, entries...)
		return len(entries), nil
	})

	libs.IoCs, libs.Allowlist = NewMatcher(iocs), NewMatcher(allow)
	libs.Geo = NewGeoDB(geo).WithMMDB(country, asn)
	libs.Counts = LibraryCounts{IoCs: int64(len(iocs)), Allowlist: int64(len(allow)), GeoIP: int64(len(geo)), MMDB: mmdbCount(country, asn)}
	return libs
}

func (l *Libraries) state(name string) *LibraryState {
	for i := range l.States {
		if l.States[i].Name == name {
			return &l.States[i]
		}
	}
	panic("unknown library " + name)
}

func mmdbCount(country, asn *MMDB) int64 {
	var count int64
	if country != nil {
		count++
	}
	if asn != nil {
		count++
	}
	return count
}

// readLibraryFile reads one file of the library directory. An empty file gives errEmptyFile.
func readLibraryFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxLibraryFileBytes {
		return nil, fmt.Errorf("larger than %d MiB", maxLibraryFileBytes>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errEmptyFile
	}
	return data, nil
}

func readMMDBFile(path string) (*MMDB, error) {
	data, err := readLibraryFile(path)
	if err != nil {
		return nil, err
	}
	db, err := ParseMMDB(data)
	if err != nil {
		return nil, errors.New("not a MaxMind database: " + err.Error())
	}
	return db, nil
}

// readList reads the files of one list library, counts what they give and sets the state of the library. parse takes the
// text of a file and returns how many entries it gave.
func (l *Libraries) readList(name string, files []string, parse func(text string) (int, error)) {
	state := l.state(name)
	entries, invalid := 0, ""
	for _, file := range files {
		path := filepath.Join(l.Dir, file)
		data, err := readLibraryFile(path)
		if err == nil {
			data, err = listText(data)
		}
		state.Files = append(state.Files, file)
		if errors.Is(err, errEmptyFile) {
			continue
		}
		if err != nil {
			if invalid == "" {
				invalid = file + ": " + err.Error()
			}
			continue
		}
		n, err := parse(string(data))
		if err != nil && invalid == "" {
			invalid = file + ": " + err.Error()
		}
		entries += n
	}
	state.Entries = int64(entries)
	switch {
	case len(files) == 0:
		state.State = LibraryMissing
	case invalid != "":
		state.State, state.Error = LibraryInvalid, invalid
	case entries == 0:
		state.State = LibraryEmpty
	default:
		state.State = LibraryReady
	}
}

// listText is the text of a list file. A web page or a binary file saved in its place is not one.
func listText(data []byte) ([]byte, error) {
	head := bytes.ToLower(bytes.TrimSpace(data[:min(len(data), 4096)]))
	if bytes.HasPrefix(head, []byte("<!doctype html")) || bytes.HasPrefix(head, []byte("<html")) || bytes.Contains(head, []byte("<script")) ||
		bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("not a text list: it looks like a web page or a binary file")
	}
	return data, nil
}

func uniqueList(text string, seen map[string]bool, out *[]IoCInput) (int, error) {
	entries, _ := ParseList(text)
	added := 0
	for _, e := range entries {
		key := e.Kind + "\x00" + strings.ToLower(e.Value)
		if seen[key] {
			continue
		}
		seen[key] = true
		*out = append(*out, e)
		added++
	}
	return added, nil
}
