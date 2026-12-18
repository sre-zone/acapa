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
	"sort"

	"github.com/sre-zone/acapa/internal/http2"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

var maxHTTP2Transactions = 65536

type http2Item struct {
	firstSeq            int64
	flowIndex           int
	firstTSNs, lastTSNs int64
	h2                  http2.Transaction
	tx                  model.HTTP2Transaction
}

func http2SummaryAdd(summary *model.HTTP2Summary, tx model.HTTP2Transaction) {
	summary.Total++
	if tx.Responded {
		summary.Matched++
	} else {
		summary.Incomplete++
	}
	if tx.Encrypted {
		summary.Encrypted++
	} else {
		summary.Plaintext++
	}
	switch {
	case tx.StatusCode >= 500 && tx.StatusCode < 600:
		summary.Status5xx++
	case tx.StatusCode >= 400 && tx.StatusCode < 500:
		summary.Status4xx++
	}
}

// parseHTTP2Flows reconstructs HTTP/2 transactions from plaintext h2c and TLS-decrypted h2 TCP connections.
func parseHTTP2Flows(flows []tcpFlow, keyStore tlsdec.KeyStore, limit int) []http2Item {
	if limit <= 0 {
		return nil
	}
	var items []http2Item
outer:
	for _, f := range flows {
		if len(items) >= limit {
			break
		}
		var (
			clientStream, serverStream []byte
			clientIP, serverIP         string
			clientPort, serverPort     uint16
			encrypted                  bool
		)
		switch {
		case http2.StartsWithPreface(f.streamAB):
			clientStream, serverStream = f.streamAB, f.streamBA
			clientIP, clientPort = f.aIP, f.aPort
			serverIP, serverPort = f.bIP, f.bPort
		case http2.StartsWithPreface(f.streamBA):
			clientStream, serverStream = f.streamBA, f.streamAB
			clientIP, clientPort = f.bIP, f.bPort
			serverIP, serverPort = f.aIP, f.aPort
		case tlsdec.LooksLikeTLS(f.streamAB) || tlsdec.LooksLikeTLS(f.streamBA):
			clientStream, serverStream = f.streamAB, f.streamBA
			clientIP, clientPort = f.aIP, f.aPort
			serverIP, serverPort = f.bIP, f.bPort
			if tlsdec.HasClientHello(f.streamBA) && !tlsdec.HasClientHello(f.streamAB) {
				clientStream, serverStream = f.streamBA, f.streamAB
				clientIP, clientPort = f.bIP, f.bPort
				serverIP, serverPort = f.aIP, f.aPort
			}
			res := tlsdec.DecryptConnection(clientStream, serverStream, keyStore)
			if res.Status != tlsdec.StatusDecrypted || res.Protocol != "http/2" {
				continue
			}
			clientStream, serverStream = res.ClientPlaintext, res.ServerPlaintext
			encrypted = true
		default:
			continue
		}
		if !http2.StartsWithPreface(clientStream) {
			continue
		}
		for flowIndex, tx := range http2.ParseConnection(clientStream, serverStream) {
			if len(items) >= limit {
				break outer
			}
			cp, sp := clientPort, serverPort
			items = append(items, http2Item{
				firstSeq: f.firstSeq, flowIndex: flowIndex, firstTSNs: f.firstTSNs, lastTSNs: f.lastTSNs, h2: tx,
				tx: model.HTTP2Transaction{
					StreamID: tx.StreamID, ClientIP: clientIP, ClientPort: &cp, ServerIP: serverIP, ServerPort: &sp,
					Encrypted: encrypted, Method: tx.Method, Scheme: tx.Scheme, Authority: tx.Authority, Path: tx.Path,
					StatusCode: tx.StatusCode, ContentType: tx.ContentType, UserAgent: tx.UserAgent,
					RequestBodyLen: tx.RequestBodyLen, ResponseBodyLen: tx.ResponseBodyLen,
					RequestPreview: tx.RequestPreview, ResponsePreview: tx.ResponsePreview, Responded: tx.Responded,
				},
			})
		}
	}
	return items
}

func sortHTTP2Items(items []http2Item) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.firstSeq != b.firstSeq {
			return a.firstSeq < b.firstSeq
		}
		if a.tx.ClientIP != b.tx.ClientIP {
			return a.tx.ClientIP < b.tx.ClientIP
		}
		if a.tx.ClientPort != nil && b.tx.ClientPort != nil && *a.tx.ClientPort != *b.tx.ClientPort {
			return *a.tx.ClientPort < *b.tx.ClientPort
		}
		return a.tx.StreamID < b.tx.StreamID
	})
}

// HTTP2Report reconstructs HTTP/2 transactions from plaintext h2c and TLS-decrypted h2 TCP connections of a capture.
func (s *Store) HTTP2Report(ctx context.Context, captureID int64, limit, offset int) (*model.HTTP2Report, error) {
	out := &model.HTTP2Report{Items: []model.HTTP2Transaction{}}
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return out, err
	}
	keys, err := s.tlsKeys(ctx, captureID)
	if err != nil {
		return out, err
	}
	keyStore := tlsdec.NewKeyStore(keys)
	flows, err := s.collectTCPFlows(ctx, captureID, capture.LinkType)
	if err != nil {
		return out, err
	}
	items := parseHTTP2Flows(flows, keyStore, maxHTTP2Transactions)
	sortHTTP2Items(items)
	out.Total = int64(len(items))
	for _, item := range items {
		http2SummaryAdd(&out.Summary, item.tx)
	}
	start, end := paginate(len(items), limit, offset)
	for _, item := range items[start:end] {
		out.Items = append(out.Items, item.tx)
	}
	return out, nil
}
