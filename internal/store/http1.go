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
	"time"

	"github.com/sre-zone/acapa/internal/flow"
	"github.com/sre-zone/acapa/internal/http1"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

var maxHTTP1Transactions = 65536

// httpPorts are the ports plain HTTP is read from even where the captured bytes of a connection do not start with a message.
var httpPorts = map[uint16]bool{80: true, 8000: true, 8008: true, 8080: true, 8081: true, 8888: true, 3128: true}

type flowHTTPTx struct {
	firstSeq int64
	index    int
	tx       model.HTTPTransaction
}

// flowHTTP returns the HTTP/1.x messages of a TCP flow by direction. A flow in the clear is read from its captured segments
// and an encrypted one from its decrypted plaintext. ok is false for a flow that carries no HTTP.
func flowHTTP(f tcpFlow, keys tlsdec.KeyStore) (reqs, resps []http1.Parsed, clientIP string, clientPort uint16, serverIP string, serverPort uint16, encrypted, ok bool) {
	if reqs, resps, clientIP, clientPort, serverIP, serverPort, ok = plainHTTP(f); ok {
		return reqs, resps, clientIP, clientPort, serverIP, serverPort, false, true
	}
	var client, server []byte
	if client, server, clientIP, clientPort, serverIP, serverPort, ok = decryptedHTTP(f, keys); !ok {
		return nil, nil, "", 0, "", 0, false, false
	}
	// Decrypted plaintext does not say which packet carried which byte, so each direction is one run without marks.
	reqs = http1.ParseRuns([]flow.Run{{Data: client}}, false, true, http1.ParseOptions{KeepBody: false})
	methods := make([]string, len(reqs))
	for i, req := range reqs {
		methods[i] = req.Method
	}
	resps = http1.ParseRuns([]flow.Run{{Data: server}}, false, false, http1.ParseOptions{KeepBody: false, RequestMethods: methods})
	return reqs, resps, clientIP, clientPort, serverIP, serverPort, true, true
}

// plainHTTP reads the HTTP/1.x messages of a connection that was captured in the clear. Each direction is taken as the runs
// of bytes the capture holds, gaps left open: a sampled or lossy capture so yields every response whose head is in it, and
// no body longer than the bytes behind its head. The direction holding a request is the client's; without a request, the
// other direction than the one holding a response is. A connection whose bytes do not start with a message is read only
// where its packets were read as HTTP on their own or its port is one HTTP is served from, so that HTTP text inside the
// content of another protocol is left alone.
func plainHTTP(f tcpFlow) (reqs, resps []http1.Parsed, clientIP string, clientPort uint16, serverIP string, serverPort uint16, ok bool) {
	// The segments of a direction are within maxTCPStreamInputBytes already, so no run is cut here.
	runsAB, _ := flow.ReassembleTCPRuns(f.segsAB, maxTCPStreamInputBytes)
	runsBA, _ := flow.ReassembleTCPRuns(f.segsBA, maxTCPStreamInputBytes)
	if !startsCaptured(runsAB) && !startsCaptured(runsBA) && !f.hasHTTP && !httpPorts[f.aPort] && !httpPorts[f.bPort] {
		return nil, nil, "", 0, "", 0, false
	}
	abRequest, baRequest := holdsMessage(runsAB, true), holdsMessage(runsBA, true)
	abResponse := false
	if !abRequest && !baRequest {
		abResponse = holdsMessage(runsAB, false)
		if !abResponse && !holdsMessage(runsBA, false) {
			return nil, nil, "", 0, "", 0, false
		}
	}
	clientRuns, clientCut, serverRuns, serverCut := runsAB, f.cutAB, runsBA, f.cutBA
	clientIP, clientPort, serverIP, serverPort = f.aIP, f.aPort, f.bIP, f.bPort
	if baRequest || (!abRequest && abResponse) {
		// A is the server: the requests come from B, or, where there is none, the responses come from A.
		clientRuns, clientCut, serverRuns, serverCut = runsBA, f.cutBA, runsAB, f.cutAB
		clientIP, clientPort, serverIP, serverPort = f.bIP, f.bPort, f.aIP, f.aPort
	}
	reqs = http1.ParseRuns(clientRuns, clientCut, true, http1.ParseOptions{KeepBody: false})
	methods := make([]string, len(reqs))
	for i, req := range reqs {
		methods[i] = req.Method
	}
	resps = http1.ParseRuns(serverRuns, serverCut, false, http1.ParseOptions{KeepBody: false, RequestMethods: methods})
	return reqs, resps, clientIP, clientPort, serverIP, serverPort, len(reqs) > 0 || len(resps) > 0
}

// startsCaptured reports whether the first captured bytes of a direction are the start of an HTTP/1.x message.
func startsCaptured(runs []flow.Run) bool {
	return len(runs) > 0 && (http1.StartsWithRequest(runs[0].Data) || http1.StartsWithResponse(runs[0].Data))
}

// holdsMessage reports whether any run of a direction holds the start of an HTTP/1.x message.
func holdsMessage(runs []flow.Run, isRequest bool) bool {
	for _, run := range runs {
		if http1.MessageStart(run.Data, isRequest) >= 0 {
			return true
		}
	}
	return false
}

// decryptedHTTP returns the decrypted HTTP/1.x plaintext of a TLS flow by direction. ok is false for a flow that is not
// TLS, that the keys given cannot decrypt, or whose plaintext is not HTTP.
func decryptedHTTP(f tcpFlow, keys tlsdec.KeyStore) (client, server []byte, clientIP string, clientPort uint16, serverIP string, serverPort uint16, ok bool) {
	if !tlsdec.LooksLikeTLS(f.streamAB) && !tlsdec.LooksLikeTLS(f.streamBA) {
		return nil, nil, "", 0, "", 0, false
	}
	cs, ss := f.streamAB, f.streamBA
	clientIP, clientPort, serverIP, serverPort = f.aIP, f.aPort, f.bIP, f.bPort
	if tlsdec.HasClientHello(ss) && !tlsdec.HasClientHello(cs) {
		cs, ss = ss, cs
		clientIP, clientPort, serverIP, serverPort = f.bIP, f.bPort, f.aIP, f.aPort
	}
	res := tlsdec.DecryptConnection(cs, ss, keys)
	if res.Status != tlsdec.StatusDecrypted {
		return nil, nil, "", 0, "", 0, false
	}
	if res.Protocol != "http/1.1" && !http1.StartsWithRequest(res.ClientPlaintext) && !http1.StartsWithResponse(res.ServerPlaintext) {
		return nil, nil, "", 0, "", 0, false
	}
	return res.ClientPlaintext, res.ServerPlaintext, clientIP, clientPort, serverIP, serverPort, true
}

// firstByte returns the number of the packet that holds the first byte of a message and the time it was captured. Where the
// run of the message carries no mark, the number is the flow's first packet plus the index of the message in the flow and
// the time is the one of the flow that is given.
func firstByte(m http1.Parsed, index, flowTS int64) (int64, *model.NanoTime) {
	if m.Num > 0 {
		index = m.Num
	}
	var at time.Time
	if !m.At.IsZero() {
		at = m.At
	} else if flowTS > 0 {
		at = time.Unix(0, flowTS).UTC()
	}
	if at.IsZero() {
		return index, nil
	}
	return index, nanoPtr(at.UnixNano())
}

// responsePreview is the preview of a response: of the bytes the capture holds of its body or, where the capture truncates
// the body and holds not one byte of it, of its head.
func responsePreview(m http1.Parsed) string {
	if m.Preview == "" && m.Incomplete && m.BodyLen == 0 {
		return m.Head
	}
	return m.Preview
}

// lastByte returns the time the last captured byte of a message was sent, falling back as firstByte does.
func lastByte(m http1.Parsed, flowTS int64) *model.NanoTime {
	var at time.Time
	switch {
	case !m.LastAt.IsZero():
		at = m.LastAt
	case !m.At.IsZero():
		at = m.At
	case flowTS > 0:
		at = time.Unix(0, flowTS).UTC()
	}
	if at.IsZero() {
		return nil
	}
	return nanoPtr(at.UnixNano())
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
		reqs, resps, clientIP, clientPort, serverIP, serverPort, encrypted, ok := flowHTTP(f, keyStore)
		if !ok {
			continue
		}
		count := max(len(reqs), len(resps))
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
			index := f.firstSeq + int64(i)
			if hasReq {
				req := reqs[i]
				summary.Requests++
				tx.RequestSeq, tx.RequestTS = firstByte(req, index, f.firstTSNs)
				tx.Method, tx.URI, tx.Version, tx.Host = req.Method, req.URI, req.Version, req.Host
				tx.UserAgent, tx.RequestBodyLen = req.UserAgent, req.BodyLen
			}
			if hasResp {
				resp := resps[i]
				summary.Responses++
				tx.ResponseSeq, _ = firstByte(resp, index, 0)
				tx.ResponseTS = lastByte(resp, f.lastTSNs)
				tx.StatusCode, tx.Reason, tx.ContentType = resp.StatusCode, resp.Reason, resp.ContentType
				tx.ContentLength, tx.ResponseBodyLen = resp.ContentLength, resp.BodyLen
				tx.ResponsePreview, tx.ResponseBinary = responsePreview(resp), resp.Binary
				tx.ResponseTruncated = resp.Incomplete
				if resp.Incomplete {
					summary.Truncated++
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
				if tx.RequestTS != nil && tx.ResponseTS != nil && tx.ResponseTS.UnixNano() >= tx.RequestTS.UnixNano() {
					delta := roundMilliseconds(tx.ResponseTS.UnixNano() - tx.RequestTS.UnixNano())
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
