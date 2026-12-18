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

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/intel"
	"github.com/sre-zone/acapa/internal/model"
)

func normalizeImportMode(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "append"
	}
	if mode != "append" && mode != "replace" {
		return "", fmt.Errorf("invalid import mode %q: want append or replace", mode)
	}
	return mode, nil
}

func (s *Store) importList(ctx context.Context, table string, entries []intel.IoCInput, skipped int, mode string) (model.IntelImportResult, error) {
	mode, err := normalizeImportMode(mode)
	if err != nil {
		return model.IntelImportResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.IntelImportResult{}, fmt.Errorf("begin import into %s: %w", table, err)
	}
	defer tx.Rollback()
	if mode == "replace" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table); err != nil {
			return model.IntelImportResult{}, fmt.Errorf("clear %s: %w", table, err)
		}
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO `+table+` (kind, value, note, created_at) VALUES (?, ?, '', ?)`)
	if err != nil {
		return model.IntelImportResult{}, fmt.Errorf("prepare %s insert: %w", table, err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, entry := range entries {
		if _, err := stmt.ExecContext(ctx, entry.Kind, entry.Value, now); err != nil {
			stmt.Close()
			return model.IntelImportResult{}, fmt.Errorf("insert into %s: %w", table, err)
		}
	}
	stmt.Close()
	var total int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&total); err != nil {
		return model.IntelImportResult{}, fmt.Errorf("count %s: %w", table, err)
	}
	if err := tx.Commit(); err != nil {
		return model.IntelImportResult{}, fmt.Errorf("commit import into %s: %w", table, err)
	}
	return model.IntelImportResult{Imported: int64(len(entries)), Skipped: int64(skipped), Total: total}, nil
}

// ImportIocs imports a local indicator list (append or replace) into the global IoC library.
func (s *Store) ImportIocs(ctx context.Context, text, mode string) (model.IntelImportResult, error) {
	entries, skipped := intel.ParseList(text)
	return s.importList(ctx, "intel_iocs", entries, skipped, mode)
}

// ImportAllowlist imports a local allowlist (append or replace) into the global allowlist.
func (s *Store) ImportAllowlist(ctx context.Context, text, mode string) (model.IntelImportResult, error) {
	entries, skipped := intel.ParseList(text)
	return s.importList(ctx, "intel_allowlist", entries, skipped, mode)
}

// ImportGeoIP imports CIDR/ASN geo entries (append or replace) into the global GeoIP table.
func (s *Store) ImportGeoIP(ctx context.Context, text, mode string) (model.IntelImportResult, error) {
	entries, skipped := intel.ParseGeoIP(text)
	mode, err := normalizeImportMode(mode)
	if err != nil {
		return model.IntelImportResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.IntelImportResult{}, fmt.Errorf("begin geo import: %w", err)
	}
	defer tx.Rollback()
	if mode == "replace" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM intel_geo`); err != nil {
			return model.IntelImportResult{}, fmt.Errorf("clear intel_geo: %w", err)
		}
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO intel_geo (cidr, country, country_code, asn, org, created_at) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return model.IntelImportResult{}, fmt.Errorf("prepare intel_geo insert: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, entry := range entries {
		if _, err := stmt.ExecContext(ctx, entry.Prefix.String(), entry.Country, entry.CountryCode, entry.ASN, entry.Org, now); err != nil {
			stmt.Close()
			return model.IntelImportResult{}, fmt.Errorf("insert intel_geo: %w", err)
		}
	}
	stmt.Close()
	var total int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM intel_geo`).Scan(&total); err != nil {
		return model.IntelImportResult{}, fmt.Errorf("count intel_geo: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return model.IntelImportResult{}, fmt.Errorf("commit geo import: %w", err)
	}
	return model.IntelImportResult{Imported: int64(len(entries)), Skipped: int64(skipped), Total: total}, nil
}

// ImportMMDB validates and stores a MaxMind DB (country or ASN) binary, replacing the same database kind.
func (s *Store) ImportMMDB(ctx context.Context, filename string, data []byte) (model.IntelImportResult, error) {
	db, err := intel.ParseMMDB(data)
	if err != nil {
		return model.IntelImportResult{}, fmt.Errorf("invalid MMDB: %w", err)
	}
	filename = strings.TrimSpace(filename)
	if filename == "" {
		filename = "import.mmdb"
	}
	if len(filename) > 255 {
		return model.IntelImportResult{}, fmt.Errorf("MMDB filename is longer than 255 bytes")
	}
	meta := db.Metadata()
	sum := sha256.Sum256(data)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO intel_mmdb (kind, filename, sha256, database_type, build_epoch, imported_at, data)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(kind) DO UPDATE SET
			filename = excluded.filename, sha256 = excluded.sha256, database_type = excluded.database_type,
			build_epoch = excluded.build_epoch, imported_at = excluded.imported_at, data = excluded.data`,
		db.Kind(), filename, hex.EncodeToString(sum[:]), meta.DatabaseType, int64(meta.BuildEpoch), now, data); err != nil {
		return model.IntelImportResult{}, fmt.Errorf("save intel mmdb: %w", err)
	}
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM intel_mmdb`).Scan(&total); err != nil {
		return model.IntelImportResult{}, fmt.Errorf("count intel_mmdb: %w", err)
	}
	return model.IntelImportResult{Imported: 1, Skipped: 0, Total: total}, nil
}

// ClearIocs removes all entries from the global IoC library.
func (s *Store) ClearIocs(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM intel_iocs`); err != nil {
		return fmt.Errorf("clear intel_iocs: %w", err)
	}
	return nil
}

// ClearAllowlist removes all entries from the global allowlist.
func (s *Store) ClearAllowlist(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM intel_allowlist`); err != nil {
		return fmt.Errorf("clear intel_allowlist: %w", err)
	}
	return nil
}

// ClearGeoIP removes all CSV GeoIP entries and imported MMDB databases.
func (s *Store) ClearGeoIP(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin clear geoip: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM intel_geo`); err != nil {
		return fmt.Errorf("clear intel_geo: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM intel_mmdb`); err != nil {
		return fmt.Errorf("clear intel_mmdb: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit clear geoip: %w", err)
	}
	return nil
}

func (s *Store) loadIoCList(ctx context.Context, table string) ([]intel.IoCInput, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, value FROM `+table+` ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("query %s: %w", table, err)
	}
	defer rows.Close()
	var out []intel.IoCInput
	for rows.Next() {
		var e intel.IoCInput
		if err := rows.Scan(&e.Kind, &e.Value); err != nil {
			return nil, fmt.Errorf("scan %s: %w", table, err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query %s: %w", table, err)
	}
	return out, nil
}

func (s *Store) loadGeoEntries(ctx context.Context) ([]intel.GeoEntry, error) {
	geoRows, err := s.db.QueryContext(ctx, `SELECT cidr, country, country_code, asn, org FROM intel_geo ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("query intel_geo: %w", err)
	}
	defer geoRows.Close()
	var geoEntries []intel.GeoEntry
	for geoRows.Next() {
		var cidr, country, code, asn, org string
		if err := geoRows.Scan(&cidr, &country, &code, &asn, &org); err != nil {
			return nil, fmt.Errorf("scan intel_geo: %w", err)
		}
		prefix, err := parsePrefixText(cidr)
		if err != nil {
			continue
		}
		geoEntries = append(geoEntries, intel.GeoEntry{Prefix: prefix, Country: country, CountryCode: code, ASN: asn, Org: org})
	}
	if err := geoRows.Err(); err != nil {
		return nil, fmt.Errorf("query intel_geo: %w", err)
	}
	return geoEntries, nil
}

func (s *Store) loadMMDBs(ctx context.Context) (*intel.MMDB, *intel.MMDB, int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, data FROM intel_mmdb ORDER BY kind`)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("query intel_mmdb: %w", err)
	}
	defer rows.Close()
	var country, asn *intel.MMDB
	var count int64
	for rows.Next() {
		var kind string
		var data []byte
		if err := rows.Scan(&kind, &data); err != nil {
			return nil, nil, 0, fmt.Errorf("scan intel_mmdb: %w", err)
		}
		db, err := intel.ParseMMDB(data)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("parse stored intel_mmdb %s: %w", kind, err)
		}
		switch kind {
		case "asn":
			asn = db
		default:
			country = db
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return nil, nil, 0, fmt.Errorf("query intel_mmdb: %w", err)
	}
	return country, asn, count, nil
}

func (s *Store) loadGeoDB(ctx context.Context) (intel.GeoDB, int64, error) {
	geoEntries, err := s.loadGeoEntries(ctx)
	if err != nil {
		return intel.GeoDB{}, 0, err
	}
	country, asn, count, err := s.loadMMDBs(ctx)
	if err != nil {
		return intel.GeoDB{}, 0, err
	}
	return intel.NewGeoDB(geoEntries).WithMMDB(country, asn), count, nil
}

func (s *Store) loadIntelLists(ctx context.Context) ([]intel.IoCInput, []intel.IoCInput, intel.GeoDB, model.IntelLibraries, error) {
	var libs model.IntelLibraries
	iocs, err := s.loadIoCList(ctx, "intel_iocs")
	if err != nil {
		return nil, nil, intel.GeoDB{}, libs, err
	}
	allow, err := s.loadIoCList(ctx, "intel_allowlist")
	if err != nil {
		return nil, nil, intel.GeoDB{}, libs, err
	}
	geoEntries, err := s.loadGeoEntries(ctx)
	if err != nil {
		return nil, nil, intel.GeoDB{}, libs, err
	}
	geo, mmdbCount, err := s.loadGeoDB(ctx)
	if err != nil {
		return nil, nil, intel.GeoDB{}, libs, err
	}
	libs = model.IntelLibraries{IoCs: int64(len(iocs)), Allowlist: int64(len(allow)), GeoIP: int64(len(geoEntries)), MMDB: mmdbCount}
	return iocs, allow, geo, libs, nil
}

func (s *Store) geoDB(ctx context.Context) (intel.GeoDB, error) {
	geo, _, err := s.loadGeoDB(ctx)
	return geo, err
}

func parsePrefixText(raw string) (netip.Prefix, error) {
	return netip.ParsePrefix(strings.TrimSpace(raw))
}

type intelEntry struct {
	kind    string
	value   string
	sources map[string]struct{}
}

func addIntelEntry(entries map[string]*intelEntry, kind, value, source string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		value = strings.TrimSuffix(value, ".")
		kind = intel.DetectKind(value)
	}
	if kind == "" {
		return
	}
	key := kind + "\x00" + strings.ToLower(value)
	e := entries[key]
	if e == nil {
		e = &intelEntry{kind: kind, value: value, sources: map[string]struct{}{}}
		entries[key] = e
	}
	if source != "" {
		e.sources[source] = struct{}{}
	}
}

func sortedSet(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func appendUnique(list []string, values ...string) []string {
	seen := map[string]bool{}
	for _, v := range list {
		seen[v] = true
	}
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		list = append(list, v)
	}
	return list
}

func externalIntelLinks(kind, value string) []model.IntelLink {
	esc := url.PathEscape(value)
	search := url.QueryEscape(value)
	switch kind {
	case intel.KindIP:
		return []model.IntelLink{
			{Name: "AbuseIPDB", URL: "https://www.abuseipdb.com/check/" + esc},
			{Name: "VirusTotal", URL: "https://www.virustotal.com/gui/ip-address/" + esc},
			{Name: "Shodan", URL: "https://www.shodan.io/host/" + esc},
		}
	case intel.KindDomain:
		return []model.IntelLink{
			{Name: "VirusTotal", URL: "https://www.virustotal.com/gui/domain/" + esc},
			{Name: "URLhaus", URL: "https://urlhaus.abuse.ch/host/" + esc + "/"},
		}
	case intel.KindHash, intel.KindCert, intel.KindJA3, intel.KindJA4, intel.KindFile, intel.KindURL:
		return []model.IntelLink{
			{Name: "VirusTotal", URL: "https://www.virustotal.com/gui/search/" + search},
		}
	}
	return []model.IntelLink{}
}

func indicatorMatchesQuery(ind model.IntelIndicator, q string) bool {
	fields := []string{ind.Value, ind.Kind, ind.Level, ind.Country, ind.CountryCode, ind.ASN, ind.Org, ind.LocalNote}
	fields = append(fields, ind.Sources...)
	fields = append(fields, ind.Signals...)
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

var intelLevelRank = map[string]int{
	"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
	"internal": 5, "clean": 6, "allow": 7, "benign": 8,
}

var validIntelKinds = map[string]bool{
	intel.KindIP: true, intel.KindDomain: true, intel.KindURL: true, intel.KindHash: true,
	intel.KindJA3: true, intel.KindJA4: true, intel.KindFile: true, intel.KindCert: true,
}

func intelVerdictKey(kind, value string) string {
	return kind + "\x00" + strings.ToLower(strings.TrimSpace(value))
}

// SetIntelVerdict stores or clears one analyst verdict for a capture indicator.
func (s *Store) SetIntelVerdict(ctx context.Context, captureID int64, kind, value, verdict, note string) (model.IntelVerdict, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	value = strings.TrimSpace(value)
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	note = strings.TrimSpace(note)
	if !validIntelKinds[kind] {
		return model.IntelVerdict{}, fmt.Errorf("invalid indicator kind %q", kind)
	}
	if value == "" {
		return model.IntelVerdict{}, fmt.Errorf("indicator value is required")
	}
	if len(value) > 512 {
		return model.IntelVerdict{}, fmt.Errorf("indicator value is longer than 512 bytes")
	}
	if len(note) > 2000 {
		return model.IntelVerdict{}, fmt.Errorf("verdict note is longer than 2000 bytes")
	}
	if verdict != "" && !model.ValidIntelVerdict(verdict) {
		return model.IntelVerdict{}, fmt.Errorf("invalid verdict %q: want benign, suspicious or malicious", verdict)
	}
	if _, err := s.GetCapture(ctx, captureID); err != nil {
		return model.IntelVerdict{}, err
	}
	now := time.Now().UTC()
	storedValue := strings.ToLower(value)
	if verdict == "" {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM capture_intel_verdicts WHERE capture_id = ? AND kind = ? AND value = ?`,
			captureID, kind, storedValue); err != nil {
			return model.IntelVerdict{}, fmt.Errorf("clear intel verdict: %w", err)
		}
		return model.IntelVerdict{Kind: kind, Value: value}, nil
	}
	upd := model.NewNanoTime(now)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO capture_intel_verdicts (capture_id, kind, value, verdict, note, updated_at_ns)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(capture_id, kind, value) DO UPDATE SET
			verdict = excluded.verdict, note = excluded.note, updated_at_ns = excluded.updated_at_ns`,
		captureID, kind, storedValue, verdict, note, upd.Time.UnixNano()); err != nil {
		return model.IntelVerdict{}, fmt.Errorf("save intel verdict: %w", err)
	}
	return model.IntelVerdict{Kind: kind, Value: value, Verdict: verdict, Note: note, UpdatedAt: upd}, nil
}

func (s *Store) loadIntelVerdicts(ctx context.Context, captureID int64) (map[string]model.IntelVerdict, error) {
	out := map[string]model.IntelVerdict{}
	rows, err := s.db.QueryContext(ctx, `SELECT kind, value, verdict, note, updated_at_ns FROM capture_intel_verdicts WHERE capture_id = ?`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query intel verdicts of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			v       model.IntelVerdict
			updated int64
		)
		if err := rows.Scan(&v.Kind, &v.Value, &v.Verdict, &v.Note, &updated); err != nil {
			return nil, fmt.Errorf("scan intel verdict of capture %d: %w", captureID, err)
		}
		if updated > 0 {
			v.UpdatedAt = model.NewNanoTime(time.Unix(0, updated).UTC())
		}
		out[intelVerdictKey(v.Kind, v.Value)] = v
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query intel verdicts of capture %d: %w", captureID, err)
	}
	return out, nil
}

// IntelReport builds the capture's indicator list with local IoC/allowlist matching, GeoIP/ASN enrichment and external lookup links.
func (s *Store) IntelReport(ctx context.Context, captureID int64, kind, level, query string, limit, offset int) (*model.IntelReport, error) {
	out := &model.IntelReport{Items: []model.IntelIndicator{}}
	if _, err := s.GetCapture(ctx, captureID); err != nil {
		return out, err
	}
	iocs, allow, geo, libs, err := s.loadIntelLists(ctx)
	if err != nil {
		return out, err
	}
	out.Libraries = libs
	verdicts, err := s.loadIntelVerdicts(ctx, captureID)
	if err != nil {
		return out, err
	}
	iocMatcher := intel.NewMatcher(iocs)
	allowMatcher := intel.NewMatcher(allow)
	dec, err := s.captureAnalysis(ctx, captureID)
	if err != nil {
		return out, err
	}
	security, err := s.securityReportWithAnalysis(ctx, captureID, "", "", 1, 0, dec)
	if err != nil {
		return out, err
	}
	secByValue := map[string]model.IoC{}
	for _, ioc := range security.IoCs {
		secByValue[strings.ToLower(ioc.Value)] = ioc
	}
	entries := map[string]*intelEntry{}

	hostRows, err := s.db.QueryContext(ctx, `SELECT ip FROM capture_hosts WHERE capture_id = ? ORDER BY bytes DESC, ip LIMIT 20000`, captureID)
	if err != nil {
		return out, fmt.Errorf("query hosts for intel of capture %d: %w", captureID, err)
	}
	for hostRows.Next() {
		var ip string
		if err := hostRows.Scan(&ip); err != nil {
			hostRows.Close()
			return out, fmt.Errorf("scan host for intel of capture %d: %w", captureID, err)
		}
		addIntelEntry(entries, intel.KindIP, ip, "host")
	}
	if err := hostRows.Err(); err != nil {
		hostRows.Close()
		return out, fmt.Errorf("query hosts for intel of capture %d: %w", captureID, err)
	}
	hostRows.Close()

	dnsRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT qname FROM capture_dns_messages WHERE capture_id = ? AND qname <> '' ORDER BY qname LIMIT 5000`, captureID)
	if err != nil {
		return out, fmt.Errorf("query DNS for intel of capture %d: %w", captureID, err)
	}
	for dnsRows.Next() {
		var qname string
		if err := dnsRows.Scan(&qname); err != nil {
			dnsRows.Close()
			return out, fmt.Errorf("scan DNS for intel of capture %d: %w", captureID, err)
		}
		addIntelEntry(entries, intel.KindDomain, qname, "dns")
	}
	if err := dnsRows.Err(); err != nil {
		dnsRows.Close()
		return out, fmt.Errorf("query DNS for intel of capture %d: %w", captureID, err)
	}
	dnsRows.Close()

	if err := s.addIntelHTTPIndicators(ctx, captureID, entries); err != nil {
		return out, err
	}

	tlsRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT sni, ja3, ja4 FROM capture_tls_messages WHERE capture_id = ? ORDER BY seq, sni, ja3, ja4 LIMIT 5000`, captureID)
	if err != nil {
		return out, fmt.Errorf("query TLS for intel of capture %d: %w", captureID, err)
	}
	for tlsRows.Next() {
		var sni, ja3, ja4 string
		if err := tlsRows.Scan(&sni, &ja3, &ja4); err != nil {
			tlsRows.Close()
			return out, fmt.Errorf("scan TLS for intel of capture %d: %w", captureID, err)
		}
		addIntelEntry(entries, "", sni, "tls")
		addIntelEntry(entries, intel.KindJA3, ja3, "tls")
		addIntelEntry(entries, intel.KindJA4, ja4, "tls")
	}
	if err := tlsRows.Err(); err != nil {
		tlsRows.Close()
		return out, fmt.Errorf("query TLS for intel of capture %d: %w", captureID, err)
	}
	tlsRows.Close()

	certRows, err := s.db.QueryContext(ctx, `SELECT sha256, subject_cn FROM capture_certs WHERE capture_id = ? ORDER BY seq, sha256 LIMIT 5000`, captureID)
	if err != nil {
		return out, fmt.Errorf("query certs for intel of capture %d: %w", captureID, err)
	}
	for certRows.Next() {
		var sha, cn string
		if err := certRows.Scan(&sha, &cn); err != nil {
			certRows.Close()
			return out, fmt.Errorf("scan certs for intel of capture %d: %w", captureID, err)
		}
		addIntelEntry(entries, intel.KindCert, sha, "tls_cert")
		cn = strings.TrimPrefix(strings.TrimSpace(cn), "*.")
		addIntelEntry(entries, "", cn, "tls_cert")
	}
	if err := certRows.Err(); err != nil {
		certRows.Close()
		return out, fmt.Errorf("query certs for intel of capture %d: %w", captureID, err)
	}
	certRows.Close()

	files, err := s.fileReportWithAnalysis(ctx, captureID, 1000, 0, dec)
	if err != nil {
		return out, err
	}
	for _, f := range files.Items {
		addIntelEntry(entries, intel.KindFile, f.Filename, "file")
		addIntelEntry(entries, intel.KindHash, f.SHA256, "file")
	}

	all := make([]model.IntelIndicator, 0, len(entries))
	for _, e := range entries {
		ind := model.IntelIndicator{
			Value: e.value, Kind: e.kind, Sources: sortedSet(e.sources),
			Level: "clean", Score: 0, Confidence: 30,
			Signals: []string{}, Techniques: []string{},
			ExternalURLs: externalIntelLinks(e.kind, e.value),
		}
		if sec, ok := secByValue[strings.ToLower(e.value)]; ok {
			ind.Level = sec.Level
			ind.Score = sec.Score
			ind.Confidence = sec.Confidence
			ind.Signals = appendUnique(ind.Signals, sec.Signals...)
			ind.Techniques = appendUnique(ind.Techniques, sec.Techniques...)
		}
		if e.kind == intel.KindIP {
			if internal, label := intel.ClassifyIP(e.value); internal {
				ind.Internal = true
				ind.Country = label
			}
			if info, ok := geo.Lookup(e.value); ok {
				ind.Country = info.Country
				ind.CountryCode = info.CountryCode
				ind.ASN = info.ASN
				ind.Org = info.Org
			}
		}
		if matched, why := iocMatcher.Match(e.kind, e.value); matched {
			ind.LocalMatch = true
			ind.LocalNote = why
			ind.Level = "critical"
			ind.Score = 100
			ind.Confidence = 95
			ind.Signals = appendUnique(ind.Signals, "local_ioc")
		}
		if matched, _ := allowMatcher.Match(e.kind, e.value); matched {
			ind.Allowlisted = true
			ind.Level = "allow"
			ind.Score = 0
			ind.Confidence = 100
			ind.Signals = appendUnique(ind.Signals, "allowlisted")
		}
		if ind.Level == "clean" && ind.Internal {
			ind.Level = "internal"
			ind.Confidence = 50
			ind.Signals = appendUnique(ind.Signals, "internal")
		}
		if verdict, ok := verdicts[intelVerdictKey(e.kind, e.value)]; ok && verdict.Verdict != "" {
			ind.Verdict = verdict.Verdict
			ind.VerdictNote = verdict.Note
			switch verdict.Verdict {
			case model.IntelVerdictMalicious:
				ind.Level, ind.Score, ind.Confidence = "critical", 100, 95
				ind.Signals = appendUnique(ind.Signals, "analyst_malicious")
			case model.IntelVerdictSuspicious:
				ind.Level, ind.Score, ind.Confidence = "high", 80, 85
				ind.Signals = appendUnique(ind.Signals, "analyst_suspicious")
			case model.IntelVerdictBenign:
				ind.Level, ind.Score, ind.Confidence = "benign", 0, 100
				ind.Signals = appendUnique(ind.Signals, "analyst_benign")
			}
		}
		sort.Strings(ind.Signals)
		sort.Strings(ind.Techniques)
		all = append(all, ind)
	}

	summary := model.IntelSummary{
		Total: int64(len(all)), ByKind: map[string]int64{}, ByLevel: map[string]int64{},
	}
	for _, ind := range all {
		summary.ByKind[ind.Kind]++
		summary.ByLevel[ind.Level]++
		if ind.LocalMatch {
			summary.LocalMatches++
		}
		if ind.Allowlisted {
			summary.Allowlisted++
		}
		if ind.Internal {
			summary.Internal++
		}
		if ind.Kind == intel.KindIP && !ind.Internal {
			summary.Public++
		}
	}
	out.Summary = summary

	kindFilter := strings.ToLower(strings.TrimSpace(kind))
	levelFilter := strings.ToLower(strings.TrimSpace(level))
	q := strings.ToLower(strings.TrimSpace(query))
	filtered := make([]model.IntelIndicator, 0, len(all))
	for _, ind := range all {
		if kindFilter != "" && kindFilter != "all" && ind.Kind != kindFilter {
			continue
		}
		if levelFilter != "" && levelFilter != "all" && ind.Level != levelFilter {
			continue
		}
		if q != "" && !indicatorMatchesQuery(ind, q) {
			continue
		}
		filtered = append(filtered, ind)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		ra, rb := intelLevelRank[a.Level], intelLevelRank[b.Level]
		if ra != rb {
			return ra < rb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Value != b.Value {
			return a.Value < b.Value
		}
		return a.Kind < b.Kind
	})
	out.Total = int64(len(filtered))
	if limit <= 0 {
		return out, nil
	}
	start, end := paginate(len(filtered), limit, offset)
	out.Items = append(out.Items, filtered[start:end]...)
	return out, nil
}

const intelHTTPIndicatorLimit = 5000

func cleanIntelHTTPHost(raw string) string {
	host := strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(host, "[]")
}

func addHTTPIntelIndicator(entries map[string]*intelEntry, host, uri, scheme, source string) {
	host = cleanIntelHTTPHost(host)
	if host == "" {
		return
	}
	addIntelEntry(entries, "", host, source)
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return
	}
	lower := strings.ToLower(uri)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		addIntelEntry(entries, intel.KindURL, uri, source)
		return
	}
	if strings.HasPrefix(uri, "/") {
		addIntelEntry(entries, intel.KindURL, scheme+"://"+host+uri, source)
	}
}

func intelHTTPScheme(encrypted bool, port *uint16) string {
	if encrypted || (port != nil && *port == 443) {
		return "https"
	}
	return "http"
}

func (s *Store) addIntelHTTPIndicators(ctx context.Context, captureID int64, entries map[string]*intelEntry) error {
	hostRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT host FROM capture_http_messages WHERE capture_id = ? AND host <> '' ORDER BY host LIMIT ?`, captureID, intelHTTPIndicatorLimit)
	if err != nil {
		return fmt.Errorf("query HTTP hosts for intel of capture %d: %w", captureID, err)
	}
	hostCount := 0
	for hostRows.Next() {
		var host string
		if err := hostRows.Scan(&host); err != nil {
			hostRows.Close()
			return fmt.Errorf("scan HTTP host for intel of capture %d: %w", captureID, err)
		}
		addIntelEntry(entries, "", cleanIntelHTTPHost(host), "http")
		hostCount++
		if hostCount >= intelHTTPIndicatorLimit {
			break
		}
	}
	if err := hostRows.Err(); err != nil {
		hostRows.Close()
		return fmt.Errorf("query HTTP hosts for intel of capture %d: %w", captureID, err)
	}
	hostRows.Close()

	uriRows, err := s.db.QueryContext(ctx, `SELECT host, uri, dst_port FROM capture_http_messages WHERE capture_id = ? AND host <> '' AND uri <> '' ORDER BY host, uri LIMIT ?`, captureID, intelHTTPIndicatorLimit)
	if err != nil {
		return fmt.Errorf("query HTTP URIs for intel of capture %d: %w", captureID, err)
	}
	uriCount := 0
	for uriRows.Next() {
		var host, uri string
		var dstPort sql.NullInt64
		if err := uriRows.Scan(&host, &uri, &dstPort); err != nil {
			uriRows.Close()
			return fmt.Errorf("scan HTTP URI for intel of capture %d: %w", captureID, err)
		}
		var port *uint16
		if dstPort.Valid && dstPort.Int64 >= 0 && dstPort.Int64 <= 65535 {
			p := uint16(dstPort.Int64)
			port = &p
		}
		addHTTPIntelIndicator(entries, host, uri, intelHTTPScheme(false, port), "http")
		uriCount++
		if uriCount >= intelHTTPIndicatorLimit {
			break
		}
	}
	if err := uriRows.Err(); err != nil {
		uriRows.Close()
		return fmt.Errorf("query HTTP URIs for intel of capture %d: %w", captureID, err)
	}
	uriRows.Close()

	txItems, _, _, err := s.httpReportFromFlows(ctx, captureID)
	if err != nil {
		return err
	}
	for i, tx := range txItems {
		if i >= intelHTTPIndicatorLimit {
			break
		}
		addHTTPIntelIndicator(entries, tx.Host, tx.URI, intelHTTPScheme(tx.Encrypted, tx.ServerPort), "http")
	}
	h2, err := s.HTTP2Report(ctx, captureID, intelHTTPIndicatorLimit, 0)
	if err != nil {
		return err
	}
	for _, tx := range h2.Items {
		scheme := strings.ToLower(strings.TrimSpace(tx.Scheme))
		if scheme != "http" && scheme != "https" {
			scheme = intelHTTPScheme(tx.Encrypted, tx.ServerPort)
		}
		addHTTPIntelIndicator(entries, tx.Authority, tx.Path, scheme, "http2")
	}
	return nil
}
