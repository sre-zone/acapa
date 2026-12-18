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
	"encoding/json"
	"fmt"
	"math"
	"sort"

	"github.com/sre-zone/acapa/internal/model"
)

func roundMilliseconds(ns int64) float64 {
	return math.Round(float64(ns)/1e3) / 1000
}

func paginate(items int, limit, offset int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if offset >= items {
		return items, items
	}
	if limit <= 0 {
		return offset, offset
	}
	end := offset + limit
	if end > items {
		end = items
	}
	return offset, end
}

type dnsPairKey struct {
	client, server string
	id             uint16
}

// DNSReport pairs DNS queries and responses of a capture and summarizes the result.
func (s *Store) DNSReport(ctx context.Context, captureID int64, limit, offset int) (*model.DNSReport, error) {
	out := &model.DNSReport{Items: []model.DNSTransaction{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, id, is_response, qname, qtype, rcode, answers
		FROM capture_dns_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query DNS messages of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	pending := map[dnsPairKey][]model.DNSMessage{}
	var transactions []model.DNSTransaction
	var latencySum float64
	for rows.Next() {
		var (
			msg         model.DNSMessage
			id          int64
			isResponse  int
			answersText string
		)
		if err := rows.Scan(&msg.Seq, &msg.TSNs, &msg.SrcIP, &msg.DstIP, &id, &isResponse, &msg.QName, &msg.QType, &msg.RCode, &answersText); err != nil {
			return out, fmt.Errorf("scan DNS message of capture %d: %w", captureID, err)
		}
		msg.ID = uint16(id)
		msg.IsResponse = isResponse != 0
		if err := json.Unmarshal([]byte(answersText), &msg.Answers); err != nil {
			return out, fmt.Errorf("decode DNS answers of packet %d in capture %d: %w", msg.Seq, captureID, err)
		}
		if msg.Answers == nil {
			msg.Answers = []string{}
		}
		if !msg.IsResponse {
			out.Summary.Queries++
			key := dnsPairKey{client: msg.SrcIP, server: msg.DstIP, id: msg.ID}
			pending[key] = append(pending[key], msg)
			continue
		}
		out.Summary.Responses++
		if msg.RCode == "NXDOMAIN" {
			out.Summary.NXDomain++
		} else if msg.RCode == "SERVFAIL" {
			out.Summary.ServFail++
		}
		key := dnsPairKey{client: msg.DstIP, server: msg.SrcIP, id: msg.ID}
		queue := pending[key]
		if len(queue) == 0 {
			out.Summary.Orphans++
			tx := model.DNSTransaction{
				ID: msg.ID, ClientIP: msg.DstIP, ServerIP: msg.SrcIP,
				QName: msg.QName, QType: msg.QType, RCode: msg.RCode, Answers: msg.Answers,
				ResponseSeq: msg.Seq, ResponseTS: nanoPtr(msg.TSNs),
			}
			transactions = append(transactions, tx)
			continue
		}
		query := queue[0]
		pending[key] = queue[1:]
		delta := msg.TSNs - query.TSNs
		if delta < 0 {
			delta = 0
		}
		latency := roundMilliseconds(delta)
		tx := model.DNSTransaction{
			ID: msg.ID, ClientIP: query.SrcIP, ServerIP: query.DstIP,
			QName: query.QName, QType: query.QType, RCode: msg.RCode, Answers: msg.Answers,
			QuerySeq: query.Seq, ResponseSeq: msg.Seq,
			QueryTS: nanoPtr(query.TSNs), ResponseTS: nanoPtr(msg.TSNs),
			LatencyMS: latency, Responded: true,
		}
		if tx.QName == "" {
			tx.QName = msg.QName
			tx.QType = msg.QType
		}
		out.Summary.Matched++
		latencySum += latency
		transactions = append(transactions, tx)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query DNS messages of capture %d: %w", captureID, err)
	}
	for _, queue := range pending {
		for _, query := range queue {
			out.Summary.Unanswered++
			transactions = append(transactions, model.DNSTransaction{
				ID: query.ID, ClientIP: query.SrcIP, ServerIP: query.DstIP,
				QName: query.QName, QType: query.QType, Answers: []string{},
				QuerySeq: query.Seq, QueryTS: nanoPtr(query.TSNs),
			})
		}
	}
	sort.Slice(transactions, func(i, j int) bool {
		si, sj := transactions[i].QuerySeq, transactions[j].QuerySeq
		if si == 0 {
			si = transactions[i].ResponseSeq
		}
		if sj == 0 {
			sj = transactions[j].ResponseSeq
		}
		if si != sj {
			return si < sj
		}
		return transactions[i].ID < transactions[j].ID
	})
	if out.Summary.Matched > 0 {
		out.Summary.AvgLatencyMS = math.Round(latencySum/float64(out.Summary.Matched)*1000) / 1000
	}
	out.Total = int64(len(transactions))
	start, end := paginate(len(transactions), limit, offset)
	out.Items = append(out.Items, transactions[start:end]...)
	return out, nil
}

func httpEndpoint(ip string, port *uint16) string {
	p := 0
	if port != nil {
		p = int(*port)
	}
	return fmt.Sprintf("%s:%05d", ip, p)
}

func httpConnectionKey(srcIP string, srcPort *uint16, dstIP string, dstPort *uint16) string {
	a := httpEndpoint(srcIP, srcPort)
	b := httpEndpoint(dstIP, dstPort)
	if a <= b {
		return a + "|" + b
	}
	return b + "|" + a
}

// HTTPReport pairs HTTP requests and responses per TCP connection, preferring reassembled HTTP/1.x flows (including TLS-decrypted traffic) and falling back to stored single-packet messages.
func (s *Store) HTTPReport(ctx context.Context, captureID int64, limit, offset int) (*model.HTTPReport, error) {
	out := &model.HTTPReport{Items: []model.HTTPTransaction{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	flowItems, flowSummary, found, err := s.httpReportFromFlows(ctx, captureID)
	if err != nil {
		return out, err
	}
	if found {
		out.Total = int64(len(flowItems))
		out.Summary = flowSummary
		start, end := paginate(len(flowItems), limit, offset)
		out.Items = append(out.Items, flowItems[start:end]...)
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, src_port, dst_port, is_request, method, uri,
			version, host, status_code, reason, content_type, content_length, user_agent, body_len
		FROM capture_http_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query HTTP messages of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	pending := map[string][]model.HTTPMessage{}
	var transactions []model.HTTPTransaction
	var durationSum float64
	for rows.Next() {
		var (
			msg              model.HTTPMessage
			srcPort, dstPort sql.NullInt64
			isRequest        int
		)
		if err := rows.Scan(&msg.Seq, &msg.TSNs, &msg.SrcIP, &msg.DstIP, &srcPort, &dstPort, &isRequest, &msg.Method,
			&msg.URI, &msg.Version, &msg.Host, &msg.StatusCode, &msg.Reason, &msg.ContentType, &msg.ContentLength,
			&msg.UserAgent, &msg.BodyLen); err != nil {
			return out, fmt.Errorf("scan HTTP message of capture %d: %w", captureID, err)
		}
		msg.SrcPort, msg.DstPort = portNull(srcPort), portNull(dstPort)
		msg.IsRequest = isRequest != 0
		key := httpConnectionKey(msg.SrcIP, msg.SrcPort, msg.DstIP, msg.DstPort)
		if msg.IsRequest {
			out.Summary.Requests++
			pending[key] = append(pending[key], msg)
			continue
		}
		out.Summary.Responses++
		if msg.StatusCode >= 400 && msg.StatusCode < 500 {
			out.Summary.Status4xx++
		} else if msg.StatusCode >= 500 && msg.StatusCode < 600 {
			out.Summary.Status5xx++
		}
		queue := pending[key]
		if len(queue) == 0 {
			out.Summary.Orphans++
			transactions = append(transactions, model.HTTPTransaction{
				ClientIP: msg.DstIP, ClientPort: msg.DstPort, ServerIP: msg.SrcIP, ServerPort: msg.SrcPort,
				ResponseSeq: msg.Seq, ResponseTS: nanoPtr(msg.TSNs),
				StatusCode: msg.StatusCode, Reason: msg.Reason, ContentType: msg.ContentType,
				ContentLength: msg.ContentLength, ResponseBodyLen: msg.BodyLen,
			})
			continue
		}
		req := queue[0]
		pending[key] = queue[1:]
		delta := msg.TSNs - req.TSNs
		if delta < 0 {
			delta = 0
		}
		duration := roundMilliseconds(delta)
		transactions = append(transactions, model.HTTPTransaction{
			ClientIP: req.SrcIP, ClientPort: req.SrcPort, ServerIP: req.DstIP, ServerPort: req.DstPort,
			RequestSeq: req.Seq, ResponseSeq: msg.Seq, RequestTS: nanoPtr(req.TSNs), ResponseTS: nanoPtr(msg.TSNs),
			Method: req.Method, URI: req.URI, Version: req.Version, Host: req.Host,
			StatusCode: msg.StatusCode, Reason: msg.Reason, ContentType: msg.ContentType, ContentLength: msg.ContentLength,
			UserAgent: req.UserAgent, RequestBodyLen: req.BodyLen, ResponseBodyLen: msg.BodyLen,
			DurationMS: duration, Responded: true,
		})
		out.Summary.Matched++
		durationSum += duration
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query HTTP messages of capture %d: %w", captureID, err)
	}
	for _, queue := range pending {
		for _, req := range queue {
			out.Summary.Incomplete++
			transactions = append(transactions, model.HTTPTransaction{
				ClientIP: req.SrcIP, ClientPort: req.SrcPort, ServerIP: req.DstIP, ServerPort: req.DstPort,
				RequestSeq: req.Seq, RequestTS: nanoPtr(req.TSNs),
				Method: req.Method, URI: req.URI, Version: req.Version, Host: req.Host,
				UserAgent: req.UserAgent, RequestBodyLen: req.BodyLen,
			})
		}
	}
	sort.Slice(transactions, func(i, j int) bool {
		si, sj := transactions[i].RequestSeq, transactions[j].RequestSeq
		if si == 0 {
			si = transactions[i].ResponseSeq
		}
		if sj == 0 {
			sj = transactions[j].ResponseSeq
		}
		if si != sj {
			return si < sj
		}
		return transactions[j].ResponseSeq < transactions[i].ResponseSeq
	})
	if out.Summary.Matched > 0 {
		out.Summary.AvgDurationMS = math.Round(durationSum/float64(out.Summary.Matched)*1000) / 1000
	}
	out.Total = int64(len(transactions))
	start, end := paginate(len(transactions), limit, offset)
	out.Items = append(out.Items, transactions[start:end]...)
	return out, nil
}
