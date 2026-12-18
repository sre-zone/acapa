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

	"github.com/sre-zone/acapa/internal/app"
	"github.com/sre-zone/acapa/internal/http1"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

var (
	maxDecryptedCredentials = 4096
	maxDecryptedFiles       = 256
	maxDecryptedFileBytes   = 8 << 20
)

type decryptedAnalysis struct {
	credentials []model.CredentialInfo
	files       []model.FileInfo
	fileData    map[string][]byte
	fileBytes   int
}

func nanoFromNS(tsNS int64) model.NanoTime {
	if tsNS <= 0 {
		return model.NanoTime{}
	}
	return model.NewNanoTime(time.Unix(0, tsNS).UTC())
}

func addDecryptedMessage(out *decryptedAnalysis, msg http1.Message, isRequest bool, seq, tsNS int64, srcIP string, srcPort uint16, dstIP string, dstPort uint16) {
	creds, file := app.ExtractHTTPParts(msg.Headers, msg.Body, msg.URI, isRequest)
	if msg.Truncated {
		file = nil
	}
	for _, c := range creds {
		if len(out.credentials) >= maxDecryptedCredentials {
			break
		}
		out.credentials = append(out.credentials, model.CredentialInfo{
			Seq: seq, Timestamp: nanoFromNS(tsNS), SrcIP: srcIP, DstIP: dstIP,
			SrcPort: tlsPortPtr(srcPort), DstPort: tlsPortPtr(dstPort),
			Source: c.Source, Username: c.Username, Password: c.Password, Token: c.Token, Detail: c.Detail,
			Encrypted: true,
		})
	}
	if file == nil || len(out.files) >= maxDecryptedFiles {
		return
	}
	if _, exists := out.fileData[file.SHA256]; exists {
		return
	}
	if out.fileBytes+len(file.Data) > maxDecryptedFileBytes {
		return
	}
	filename := file.Filename
	if filename == "" {
		filename = fmt.Sprintf("response-%d", seq)
	}
	out.files = append(out.files, model.FileInfo{
		Seq: seq, Timestamp: nanoFromNS(tsNS), Source: file.Source, Filename: filename,
		ContentType: file.ContentType, Size: int64(file.Size), SHA256: file.SHA256, Magic: file.Magic,
		Encrypted: true,
	})
	out.fileData[file.SHA256] = append([]byte(nil), file.Data...)
	out.fileBytes += len(file.Data)
}

// decryptedAnalysis decodes TLS HTTP/1.1 flows of a capture using stored keys and extracts credentials, tokens and files.
func (s *Store) decryptedAnalysis(ctx context.Context, captureID int64) (*decryptedAnalysis, error) {
	out := &decryptedAnalysis{fileData: map[string][]byte{}}
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return out, err
	}
	keys, err := s.tlsKeys(ctx, captureID)
	if err != nil {
		return out, err
	}
	if len(keys) == 0 {
		return out, nil
	}
	flows, err := s.collectTCPFlows(ctx, captureID, capture.LinkType)
	if err != nil {
		return out, err
	}
	keyStore := tlsdec.NewKeyStore(keys)
	for _, f := range flows {
		if len(out.credentials) >= maxDecryptedCredentials && len(out.files) >= maxDecryptedFiles {
			break
		}
		client, server, clientIP, clientPort, serverIP, serverPort, encrypted, ok := http1Orient(f, keyStore)
		if !ok || !encrypted {
			continue
		}
		reqs := http1.ParseStreamWithOptions(client, true, http1.ParseOptions{KeepBody: true})
		methods := make([]string, len(reqs))
		for i := range reqs {
			methods[i] = reqs[i].Method
		}
		resps := http1.ParseStreamWithOptions(server, false, http1.ParseOptions{KeepBody: true, RequestMethods: methods})
		count := len(reqs)
		if len(resps) > count {
			count = len(resps)
		}
		for i := 0; i < count; i++ {
			baseSeq := f.firstSeq + int64(i*2)
			if i < len(reqs) {
				addDecryptedMessage(out, reqs[i], true, baseSeq, f.firstTSNs, clientIP, clientPort, serverIP, serverPort)
			}
			if i < len(resps) {
				addDecryptedMessage(out, resps[i], false, baseSeq+1, f.lastTSNs, serverIP, serverPort, clientIP, clientPort)
			}
		}
	}
	return out, nil
}

func mergeDecryptedSecurityFacts(facts *security.Facts, dec *decryptedAnalysis) {
	if dec == nil {
		return
	}
	for _, c := range dec.credentials {
		ts := int64(0)
		if !c.Timestamp.IsZero() {
			ts = c.Timestamp.Time.UnixNano()
		}
		facts.Credentials = append(facts.Credentials, security.CredFact{
			Seq: c.Seq, TSNs: ts, SrcIP: c.SrcIP, DstIP: c.DstIP,
			Source: c.Source, Username: c.Username, Detail: c.Detail, Encrypted: c.Encrypted,
		})
	}
	for _, f := range dec.files {
		ts := int64(0)
		if !f.Timestamp.IsZero() {
			ts = f.Timestamp.Time.UnixNano()
		}
		facts.Files = append(facts.Files, security.FileFact{
			Seq: f.Seq, TSNs: ts, Filename: f.Filename, ContentType: f.ContentType,
			Magic: f.Magic, SHA256: f.SHA256, Size: f.Size, Encrypted: f.Encrypted,
		})
	}
}
