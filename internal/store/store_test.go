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
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "acapa.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOpenCreatesSchemaAndAppliesPragmas(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	for pragma, want := range map[string]string{
		"journal_mode":       "wal",
		"foreign_keys":       "1",
		"busy_timeout":       "5000",
		"journal_size_limit": "67108864",
	} {
		var got string
		if err := s.db.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil {
			t.Fatalf("PRAGMA %s: %v", pragma, err)
		}
		if got != want {
			t.Errorf("PRAGMA %s = %q, want %q", pragma, got, want)
		}
	}

	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	if got, want := strings.Join(tables, ","), "capture_alert_triage,capture_arp,capture_audit_events,capture_case_alerts,capture_cases,capture_certs,capture_credentials,capture_dhcp,capture_dns_messages,capture_files,capture_host_macs,capture_host_ports,capture_hosts,capture_http_messages,capture_intel_verdicts,capture_layers,capture_suppressions,capture_tls_keys,capture_tls_messages,captures,intel_allowlist,intel_geo,intel_iocs,intel_mmdb,packet_details,packets,schema_migrations"; got != want {
		t.Errorf("tables = %q, want %q", got, want)
	}
}

func TestOpenReusesExistingDatabase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nested", "acapa.db")

	s1, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if _, err := s1.db.ExecContext(ctx, `INSERT INTO captures (name, filename, status, created_at) VALUES ('a.pcap', 'a.pcap', 'queued', '2026-12-14T08:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	s1.Close()

	s2, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer s2.Close()
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 13} {
		var count int
		if err := s2.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Errorf("%s has %d rows after reopening, want %d", table, count, want)
		}
	}
}

func TestOpenRejectsUnwritableLocation(t *testing.T) {
	if _, err := Open(context.Background(), "/dev/null/acapa.db"); err == nil {
		t.Fatal("Open under /dev/null succeeded, want error")
	}
}

func TestOpenRejectsDatabaseFromANewerBinary(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "acapa.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (999, '2026-12-14T08:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	s.Close()

	if _, err := Open(ctx, path); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("Open on a database with a newer schema version error = %v, want one mentioning newer", err)
	}
}

func TestOpenUpgradesVersion1Database(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "acapa.db")
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	initSQL, err := migrations.ReadFile("migrations/001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, string(initSQL)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (1, '2026-12-14T08:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO captures (name, filename, status, created_at) VALUES ('old.pcap', 'old.pcap', 'completed', '2026-12-14T08:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO packets (capture_id, seq, ts_ns, cap_len, wire_len, src, dst, network, transport, protocol, info, layers)
		VALUES (1, 1, 100, 60, 60, '10.0.0.1', '10.0.0.2', 'IPv4', 'TCP', 'TCP', 'old', '["eth","ipv4","tcp"]')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open after version 1: %v", err)
	}
	defer s.Close()
	var applied int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != 13 {
		t.Fatalf("schema_migrations count = %d, %v; want 13", applied, err)
	}
	page, err := s.ListPackets(ctx, 1, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("ListPackets after upgrade = %+v, %v; want the old packet", page, err)
	}
	p := page.Items[0]
	if p.Info != "old" || p.TCPFlags != 0 || p.TCPAnomalies != 0 || p.PayloadLen != 0 || p.Malformed || p.ChecksumBad || p.Service != "" || p.AppFlags != 0 || p.DNSQName != "" || p.DNSQType != "" || p.HTTPMethod != "" || p.HTTPHost != "" || p.HTTPURI != "" || p.HTTPStatus != 0 || p.TLSSNI != "" || p.TLSVersion != "" {
		t.Errorf("packet after upgrade = %+v", p)
	}
	for _, table := range []string{"capture_layers", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs", "capture_credentials", "capture_files"} {
		if _, err := s.db.ExecContext(ctx, `SELECT COUNT(*) FROM `+table); err != nil {
			t.Errorf("%s missing after upgrade: %v", table, err)
		}
	}
}
