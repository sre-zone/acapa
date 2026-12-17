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

// CaptureReport is the full analysis snapshot of one capture used by the report view and exporters.
type CaptureReport struct {
	GeneratedAt   NanoTime           `json:"generated_at"`
	Capture       Capture            `json:"capture"`
	Protocols     []ProtocolStat     `json:"protocols"`
	Layers        []LayerStat        `json:"layers"`
	Conversations []ConversationStat `json:"conversations"`
	Endpoints     EndpointStats      `json:"endpoints"`
	Hosts         HostStats          `json:"hosts"`
	Flows         FlowReport         `json:"flows"`
	DNS           DNSReport          `json:"dns"`
	HTTP          HTTPReport         `json:"http"`
	TLS           TLSReport          `json:"tls"`
	Certificates  CertificateReport  `json:"certificates"`
	Credentials   CredentialReport   `json:"credentials"`
	Files         FileReport         `json:"files"`
	Security      SecurityReport     `json:"security"`
	Cases         []Case             `json:"cases"`
	Suppressions  []Suppression      `json:"suppressions"`
}
