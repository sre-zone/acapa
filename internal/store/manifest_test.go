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
	"errors"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestCaptureManifestStore(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, scanID := seedSecurityWorkflowCapture(t, s)
	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "verified"); err != nil {
		t.Fatal(err)
	}
	created, err := s.CreateCase(ctx, c.ID, "Incident 1", "note", []string{scanID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSuppression(ctx, c.ID, "port_scan", "no-match", "noise"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetIntelVerdict(ctx, c.ID, "ip", "10.0.0.1", "malicious", "analyst review"); err != nil {
		t.Fatal(err)
	}

	manifest, err := s.CaptureManifest(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Schema != model.EvidenceManifestSchema || manifest.GeneratedAt.IsZero() ||
		manifest.Tool.Name != "acapa" || manifest.Tool.Version == "" {
		t.Errorf("manifest header = %+v tool=%+v", manifest, manifest.Tool)
	}
	if manifest.Capture.ID != c.ID || manifest.Capture.Name != "workflow" || manifest.Capture.SHA256 != "sha-workflow" {
		t.Errorf("manifest capture = %+v", manifest.Capture)
	}
	if manifest.Counts.Packets != manifest.Capture.PacketCount || manifest.Counts.Alerts != 4 || manifest.Counts.Files != 1 ||
		manifest.Counts.FileBytes != 123 || manifest.Counts.Credentials != 1 || manifest.Counts.CredentialPasswords != 1 ||
		manifest.Counts.Cases != 1 || manifest.Counts.Suppressions != 1 || manifest.Counts.Verdicts != 1 {
		t.Errorf("manifest counts = %+v", manifest.Counts)
	}
	if len(manifest.Alerts) != 4 || len(manifest.Files) != 1 || len(manifest.Cases) != 1 ||
		len(manifest.Suppressions) != 1 || len(manifest.Verdicts) != 1 {
		t.Errorf("manifest lists = alerts %d files %d cases %d suppressions %d verdicts %d",
			len(manifest.Alerts), len(manifest.Files), len(manifest.Cases), len(manifest.Suppressions), len(manifest.Verdicts))
	}
	if manifest.Files[0].Filename != "payload.exe" || manifest.Files[0].SHA256 != "file-sha-1" {
		t.Errorf("manifest file = %+v", manifest.Files[0])
	}
	if manifest.Cases[0].ID != created.ID || len(manifest.Cases[0].AlertIDs) != 1 || manifest.Cases[0].AlertIDs[0] != scanID {
		t.Errorf("manifest case = %+v", manifest.Cases[0])
	}
	if manifest.Verdicts[0].Kind != "ip" || manifest.Verdicts[0].Value != "10.0.0.1" ||
		manifest.Verdicts[0].Verdict != "malicious" || manifest.Verdicts[0].Note != "analyst review" {
		t.Errorf("manifest verdict = %+v", manifest.Verdicts[0])
	}
	if manifest.Limits.AlertsReturned != 4 || manifest.Limits.AlertsTotal != 4 ||
		manifest.Limits.FilesReturned != 1 || manifest.Limits.FilesTotal != 1 ||
		manifest.Limits.Truncated || len(manifest.Limits.Notes) == 0 {
		t.Errorf("manifest limits = %+v", manifest.Limits)
	}
	foundConfirmed := false
	for _, a := range manifest.Alerts {
		if a.RuleID == "port_scan" && a.Status == model.TriageConfirmed && a.Note == "verified" {
			foundConfirmed = true
		}
	}
	if !foundConfirmed {
		t.Errorf("manifest alerts missing triage: %+v", manifest.Alerts)
	}

	empty := createCapture(t, s, "empty-manifest")
	emptyManifest, err := s.CaptureManifest(ctx, empty.ID)
	if err != nil {
		t.Fatal(err)
	}
	if emptyManifest.Alerts == nil || emptyManifest.Assets == nil || emptyManifest.IoCs == nil ||
		emptyManifest.Files == nil || emptyManifest.Certificates == nil || emptyManifest.Cases == nil ||
		emptyManifest.Suppressions == nil || emptyManifest.Verdicts == nil || emptyManifest.Limits.Truncated {
		t.Errorf("empty manifest has nil slices or truncated: %+v", emptyManifest)
	}
	if _, err := s.CaptureManifest(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture manifest error = %v, want ErrNotFound", err)
	}
}
