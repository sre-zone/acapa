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

func TestCaptureReportStore(t *testing.T) {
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
	sup, err := s.CreateSuppression(ctx, c.ID, "port_scan", "no-match", "noise")
	if err != nil {
		t.Fatal(err)
	}

	rep, err := s.CaptureReport(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rep.GeneratedAt.IsZero() || rep.Capture.ID != c.ID || rep.Capture.Name != "workflow" {
		t.Errorf("report header = %+v", rep)
	}
	if rep.Security.Total != 4 || len(rep.Security.Items) != 4 || rep.Security.Summary.Total != 4 ||
		rep.Security.Summary.Suppressed != 0 {
		t.Errorf("report security = total %d items %d summary %+v", rep.Security.Total, len(rep.Security.Items), rep.Security.Summary)
	}
	var scan *model.Alert
	for i := range rep.Security.Items {
		if rep.Security.Items[i].ID == scanID {
			scan = &rep.Security.Items[i]
		}
	}
	if scan == nil || scan.Status != model.TriageConfirmed || scan.Note != "verified" {
		t.Errorf("report triaged alert = %+v", scan)
	}
	if len(rep.Cases) != 1 || rep.Cases[0].ID != created.ID || rep.Cases[0].Title != "Incident 1" {
		t.Errorf("report cases = %+v", rep.Cases)
	}
	if len(rep.Suppressions) != 1 || rep.Suppressions[0].ID != sup.ID || rep.Suppressions[0].Value != "no-match" {
		t.Errorf("report suppressions = %+v", rep.Suppressions)
	}
	if rep.Credentials.Total != 1 || len(rep.Credentials.Items) != 1 || rep.Credentials.Items[0].Username != "alice" {
		t.Errorf("report credentials = %+v", rep.Credentials)
	}
	if rep.Files.Total != 1 || len(rep.Files.Items) != 1 || rep.Files.Items[0].Filename != "payload.exe" {
		t.Errorf("report files = %+v", rep.Files)
	}
	if rep.Flows.Total == 0 || len(rep.Flows.Items) == 0 {
		t.Errorf("report flows = %+v", rep.Flows)
	}
	if rep.Endpoints.Total == 0 || len(rep.Endpoints.Items) == 0 || len(rep.Conversations) == 0 {
		t.Errorf("report traffic = endpoints %+v conversations %+v", rep.Endpoints, rep.Conversations)
	}
	if rep.DNS.Total != 0 || rep.HTTP.Total != 0 || rep.TLS.Total != 0 || rep.Certificates.Total != 0 {
		t.Errorf("report app should be empty = dns %d http %d tls %d certs %d",
			rep.DNS.Total, rep.HTTP.Total, rep.TLS.Total, rep.Certificates.Total)
	}

	empty := createCapture(t, s, "empty")
	emptyRep, err := s.CaptureReport(ctx, empty.ID)
	if err != nil {
		t.Fatal(err)
	}
	if emptyRep.Protocols == nil || emptyRep.Cases == nil || emptyRep.Suppressions == nil ||
		emptyRep.Security.Items == nil || emptyRep.Flows.Items == nil || emptyRep.Security.Assets == nil {
		t.Errorf("empty report has nil slices: %+v", emptyRep)
	}
	if _, err := s.CaptureReport(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture report error = %v, want ErrNotFound", err)
	}
}
