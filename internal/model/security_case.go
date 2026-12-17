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

package model

// Case is one analyst case grouping selected alert IDs of a capture.
type Case struct {
	ID        int64    `json:"id"`
	CaptureID int64    `json:"capture_id"`
	Title     string   `json:"title"`
	Note      string   `json:"note"`
	AlertIDs  []string `json:"alert_ids"`
	CreatedAt NanoTime `json:"created_at"`
	UpdatedAt NanoTime `json:"updated_at"`
}

// CaseExport is the live evidence snapshot of a case with its selected alerts (and triage status/notes).
type CaseExport struct {
	Case   Case    `json:"case"`
	Alerts []Alert `json:"alerts"`
}

// AuditEvent is one security workflow action recorded for a capture.
type AuditEvent struct {
	ID        int64    `json:"id"`
	Actor     string   `json:"actor"`
	Action    string   `json:"action"`
	Target    string   `json:"target"`
	Detail    string   `json:"detail"`
	CreatedAt NanoTime `json:"created_at"`
}

// AuditReport is one page of audit events plus the total count.
type AuditReport struct {
	Total int64        `json:"total"`
	Items []AuditEvent `json:"items"`
}
