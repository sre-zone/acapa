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
	"fmt"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	reportConversationLimit = 20
	reportEndpointLimit     = 20
	reportHostLimit         = 200
	reportFlowLimit         = 100
	reportAppLimit          = 100
	reportAlertLimit        = 1000
)

// CaptureReport assembles the cross-section analysis snapshot and exported report model of one capture.
func (s *Store) CaptureReport(ctx context.Context, captureID int64) (*model.CaptureReport, error) {
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return nil, fmt.Errorf("capture report: %w", err)
	}
	protocols, err := s.ProtocolStats(ctx, captureID)
	if err != nil {
		return nil, fmt.Errorf("capture report protocols: %w", err)
	}
	layers, err := s.LayerStats(ctx, captureID)
	if err != nil {
		return nil, fmt.Errorf("capture report layers: %w", err)
	}
	conversations, err := s.ConversationStats(ctx, captureID, model.SortByBytes, reportConversationLimit)
	if err != nil {
		return nil, fmt.Errorf("capture report conversations: %w", err)
	}
	endpoints, err := s.EndpointStats(ctx, captureID, model.SortByBytes, reportEndpointLimit)
	if err != nil {
		return nil, fmt.Errorf("capture report endpoints: %w", err)
	}
	hosts, err := s.HostStats(ctx, captureID, reportHostLimit)
	if err != nil {
		return nil, fmt.Errorf("capture report hosts: %w", err)
	}
	flows, err := s.FlowReport(ctx, captureID, "all", model.FlowSortBytes, true, reportFlowLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report flows: %w", err)
	}
	dns, err := s.DNSReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report dns: %w", err)
	}
	http, err := s.HTTPReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report http: %w", err)
	}
	tls, err := s.TLSReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report tls: %w", err)
	}
	certificates, err := s.CertificateReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report certificates: %w", err)
	}
	credentials, err := s.CredentialReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report credentials: %w", err)
	}
	files, err := s.FileReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report files: %w", err)
	}
	securityReport, err := s.SecurityReport(ctx, captureID, "all", "all", reportAlertLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report security: %w", err)
	}
	cases, err := s.Cases(ctx, captureID)
	if err != nil {
		return nil, fmt.Errorf("capture report cases: %w", err)
	}
	suppressions, err := s.Suppressions(ctx, captureID)
	if err != nil {
		return nil, fmt.Errorf("capture report suppressions: %w", err)
	}
	return &model.CaptureReport{
		GeneratedAt:   model.NewNanoTime(time.Now().UTC()),
		Capture:       *capture,
		Protocols:     protocols,
		Layers:        layers,
		Conversations: conversations,
		Endpoints:     endpoints,
		Hosts:         hosts,
		Flows:         *flows,
		DNS:           *dns,
		HTTP:          *http,
		TLS:           *tls,
		Certificates:  *certificates,
		Credentials:   *credentials,
		Files:         *files,
		Security:      *securityReport,
		Cases:         cases,
		Suppressions:  suppressions,
	}, nil
}
