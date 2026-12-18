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
	"math"
	"sort"

	"github.com/sre-zone/acapa/internal/http1"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

var maxHTTP1Transactions = 65536

type flowHTTPTx struct {
	firstSeq int64
	index    int
	tx       model.HTTPTransaction
}

func http1Orient(f tcpFlow, keys tlsdec.KeyStore) (client, server []byte, clientIP string, clientPort uint16, serverIP string, serverPort uint16, encrypted, ok bool) {
	switch {
	case http1.StartsWithRequest(f.streamAB):
		return f.streamAB, f.streamBA, f.aIP, f.aPort, f.bIP, f.bPort, false, true
	case http1.StartsWithRequest(f.streamBA):
		return f.streamBA, f.streamAB, f.bIP, f.bPort, f.aIP, f.aPort, false, true
	case http1.StartsWithResponse(f.streamAB):
		return f.streamBA, f.streamAB, f.bIP, f.bPort, f.aIP, f.aPort, false, true
	case http1.StartsWithResponse(f.streamBA):
		return f.streamAB, f.streamBA, f.aIP, f.aPort, f.bIP, f.bPort, false, true
	}
	if !tlsdec.LooksLikeTLS(f.streamAB) && !tlsdec.LooksLikeTLS(f.streamBA) {
		return nil, nil, "", 0, "", 0, false, false
	}
	cs, ss := f.streamAB, f.streamBA
	clientIP, clientPort, serverIP, serverPort = f.aIP, f.aPort, f.bIP, f.bPort
	if tlsdec.HasClientHello(ss) && !tlsdec.HasClientHello(cs) {
		cs, ss = ss, cs
		clientIP, clientPort, serverIP, serverPort = f.bIP, f.bPort, f.aIP, f.aPort
	}
	res := tlsdec.DecryptConnection(cs, ss, keys)
	if res.Status != tlsdec.StatusDecrypted {
		return nil, nil, "", 0, "", 0, false, false
	}
	if res.Protocol != "http/1.1" && !http1.StartsWithRequest(res.ClientPlaintext) && !http1.StartsWithResponse(res.ServerPlaintext) {
		return nil, nil, "", 0, "", 0, false, false
	}
	return res.ClientPlaintext, res.ServerPlaintext, clientIP, clientPort, serverIP, serverPort, true, true
}

func (s *Store) httpReportFromFlows(ctx context.Context, captureID int64) ([]model.HTTPTransaction, model.HTTPSummary, bool, error) {
	var summary model.HTTPSummary
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return nil, summary, false, err
	}
	keys, err := s.tlsKeys(ctx, captureID)
	if err != nil {
		return nil, summary, false, err
	}
	keyStore := tlsdec.NewKeyStore(keys)
	flows, err := s.collectTCPFlows(ctx, captureID, capture.LinkType)
	if err != nil {
		return nil, summary, false, err
	}
	var items []flowHTTPTx
	var durationSum float64
	for _, f := range flows {
		if len(items) >= maxHTTP1Transactions {
			break
		}
		client, server, clientIP, clientPort, serverIP, serverPort, encrypted, ok := http1Orient(f, keyStore)
		if !ok {
			continue
		}
		reqs := http1.ParseStreamWithOptions(client, true, http1.ParseOptions{KeepBody: false})
		methods := make([]string, len(reqs))
		for i, req := range reqs {
			methods[i] = req.Method
		}
		resps := http1.ParseStreamWithOptions(server, false, http1.ParseOptions{KeepBody: false, RequestMethods: methods})
		count := len(reqs)
		if len(resps) > count {
			count = len(resps)
		}
		for i := 0; i < count; i++ {
			if len(items) >= maxHTTP1Transactions {
				break
			}
			tx := model.HTTPTransaction{
				ClientIP: clientIP, ClientPort: tlsPortPtr(clientPort),
				ServerIP: serverIP, ServerPort: tlsPortPtr(serverPort),
				Encrypted: encrypted,
			}
			hasReq := i < len(reqs)
			hasResp := i < len(resps)
			seq := f.firstSeq + int64(i)
			if hasReq {
				req := reqs[i]
				summary.Requests++
				tx.RequestSeq = seq
				tx.Method, tx.URI, tx.Version, tx.Host = req.Method, req.URI, req.Version, req.Host
				tx.UserAgent, tx.RequestBodyLen = req.UserAgent, req.BodyLen
				if f.firstTSNs > 0 {
					tx.RequestTS = nanoPtr(f.firstTSNs)
				}
			}
			if hasResp {
				resp := resps[i]
				summary.Responses++
				tx.ResponseSeq = seq
				tx.StatusCode, tx.Reason, tx.ContentType = resp.StatusCode, resp.Reason, resp.ContentType
				tx.ContentLength, tx.ResponseBodyLen = resp.ContentLength, resp.BodyLen
				tx.ResponsePreview = resp.Preview
				if f.lastTSNs > 0 {
					tx.ResponseTS = nanoPtr(f.lastTSNs)
				}
				if resp.StatusCode >= 400 && resp.StatusCode < 500 {
					summary.Status4xx++
				} else if resp.StatusCode >= 500 && resp.StatusCode < 600 {
					summary.Status5xx++
				}
			}
			switch {
			case hasReq && hasResp:
				tx.Responded = true
				summary.Matched++
				if f.firstTSNs > 0 && f.lastTSNs >= f.firstTSNs {
					delta := roundMilliseconds(f.lastTSNs - f.firstTSNs)
					tx.DurationMS = delta
					durationSum += delta
				}
			case hasReq:
				summary.Incomplete++
			default:
				summary.Orphans++
			}
			items = append(items, flowHTTPTx{firstSeq: f.firstSeq, index: i, tx: tx})
		}
	}
	if len(items) == 0 {
		return nil, summary, false, nil
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.firstSeq != b.firstSeq {
			return a.firstSeq < b.firstSeq
		}
		if a.index != b.index {
			return a.index < b.index
		}
		if a.tx.ClientIP != b.tx.ClientIP {
			return a.tx.ClientIP < b.tx.ClientIP
		}
		if a.tx.ClientPort != nil && b.tx.ClientPort != nil && *a.tx.ClientPort != *b.tx.ClientPort {
			return *a.tx.ClientPort < *b.tx.ClientPort
		}
		return a.tx.URI < b.tx.URI
	})
	if summary.Matched > 0 {
		summary.AvgDurationMS = math.Round(durationSum/float64(summary.Matched)*1000) / 1000
	}
	out := make([]model.HTTPTransaction, 0, len(items))
	for _, item := range items {
		out = append(out, item.tx)
	}
	return out, summary, true, nil
}
