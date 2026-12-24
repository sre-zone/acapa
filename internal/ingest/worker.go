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

package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/sre-zone/acapa/internal/analyze"
	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
	"github.com/sre-zone/acapa/internal/store"
)

const (
	batchMaxPackets = 1000
	batchMaxBytes   = 8 << 20
	busyRetries     = 5
	busyBaseDelay   = 100 * time.Millisecond
	missingUpload   = "上传文件不存在，请重新上传"
)

// decodePacket decodes one captured packet; tests replace it to observe or stop the worker.
var decodePacket = decode.Packet

// Run is the worker loop: it parses queued captures one at a time, smallest id first, and waits for Notify when the queue is empty. It returns when ctx is cancelled, after putting the capture it was parsing back to queued.
func (s *Service) Run(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		id, ok, err := s.nextQueued(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.ErrorContext(ctx, "ingest: query queued captures", "err", err)
			if !s.wait(ctx, time.Second) {
				return
			}
			continue
		}
		if !ok {
			if !s.wait(ctx, 0) {
				return
			}
			continue
		}
		s.process(ctx, id)
	}
}

// nextQueued returns the smallest queued capture id, under the lock that Receive holds while it inserts the record and moves the upload file into place.
func (s *Service) nextQueued(ctx context.Context) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.store.NextQueued(ctx)
}

// wait sleeps until Notify, until the timeout (0 waits without a timeout) or until ctx is done; it reports whether it woke before cancellation.
func (s *Service) wait(ctx context.Context, timeout time.Duration) bool {
	var tick <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		tick = timer.C
	}
	select {
	case <-ctx.Done():
		return false
	case <-s.wake:
		return true
	case <-tick:
		return true
	}
}

// process parses one queued capture through to completed or failed. A cancelled context returns the capture to the queue after storing the batch in hand.
func (s *Service) process(ctx context.Context, id int64) {
	if ctx.Err() != nil {
		return
	}
	path := s.uploadPath(id)
	if _, err := os.Stat(path); err != nil {
		message := fmt.Sprintf("open upload file: %v", err)
		if errors.Is(err, fs.ErrNotExist) {
			message = missingUpload
		}
		s.finish(ctx, id, model.StatusFailed, message, "")
		return
	}
	r, err := pcapfile.Open(path)
	if err != nil {
		s.finish(ctx, id, model.StatusFailed, err.Error(), "")
		return
	}
	defer r.Close()
	err = s.withBusy(ctx, func(c context.Context) error {
		return s.store.StartCapture(c, id, string(r.Format()), uint32(r.LinkType()), decode.LinkTypeName(r.LinkType()))
	})
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		s.finish(ctx, id, model.StatusFailed, err.Error(), "")
		return
	}
	state := &progress{}
	an := analyze.New()
	result := s.readBatches(ctx, id, r, state, an)
	if result.cancelled {
		return
	}
	if result.err != "" {
		s.finish(ctx, id, model.StatusFailed, result.err, "")
		return
	}
	final := state.snapshot(r.Size())
	if err := s.withBusy(ctx, func(c context.Context) error {
		return s.store.InsertPackets(c, id, nil, &final)
	}); err != nil {
		if ctx.Err() != nil {
			shutdownCtx := context.WithoutCancel(ctx)
			if rerr := s.withBusy(shutdownCtx, func(c context.Context) error { return s.store.RequeueCapture(c, id) }); rerr != nil {
				slog.Error("ingest: requeue stopped capture", "capture", id, "err", rerr)
			}
			return
		}
		s.finish(ctx, id, model.StatusFailed, err.Error(), "")
		return
	}
	if err := s.importDSBKeys(ctx, id, path, r.Format()); err != nil {
		if ctx.Err() != nil {
			shutdownCtx := context.WithoutCancel(ctx)
			if rerr := s.withBusy(shutdownCtx, func(c context.Context) error { return s.store.RequeueCapture(c, id) }); rerr != nil {
				slog.Error("ingest: requeue stopped capture", "capture", id, "err", rerr)
			}
			return
		}
		s.finish(ctx, id, model.StatusFailed, err.Error(), "")
		return
	}
	s.finish(ctx, id, model.StatusCompleted, "", parseWarning(r.Skips()))
}

// batchOutcome is how readBatches ended: at the end of the file, on an error that fails the capture, or because the service is stopping.
type batchOutcome struct {
	completed bool
	cancelled bool
	err       string
}

// readBatches reads the file packet by packet, decoding each into a row and storing rows in batches of at most batchMaxPackets packets or batchMaxBytes raw bytes, whichever comes first, with the progress counters in the same transaction. When the context is cancelled it stores the rows in hand and moves the capture back to queued.
func (s *Service) readBatches(ctx context.Context, id int64, r *pcapfile.Reader, state *progress, an *analyze.Analyzer) batchOutcome {
	rows := make([]store.PacketRow, 0, batchMaxPackets)
	size := 0
	flush := func(c context.Context) error {
		if len(rows) == 0 {
			return nil
		}
		snapshot := state.snapshot(r.BytesRead())
		facts := an.Snapshot()
		if err := s.withBusy(c, func(c context.Context) error { return s.store.InsertBatch(c, id, rows, &snapshot, &facts) }); err != nil {
			return err
		}
		an.ResetBatch()
		rows = rows[:0]
		size = 0
		return nil
	}
	shutdown := func() batchOutcome {
		c := context.WithoutCancel(ctx)
		if err := flush(c); err != nil {
			slog.Error("ingest: store the batch of a stopped capture", "capture", id, "err", err)
		}
		if err := s.withBusy(c, func(c context.Context) error { return s.store.RequeueCapture(c, id) }); err != nil {
			slog.Error("ingest: requeue stopped capture", "capture", id, "err", err)
		}
		return batchOutcome{cancelled: true}
	}
	fail := func(message string) batchOutcome {
		if err := flush(ctx); err != nil {
			if ctx.Err() != nil {
				return shutdown()
			}
			message += "; storing the batch: " + err.Error()
		}
		return batchOutcome{err: message}
	}
	for {
		if ctx.Err() != nil {
			return shutdown()
		}
		p, err := r.Read()
		if errors.Is(err, io.EOF) {
			if err := flush(ctx); err != nil {
				if ctx.Err() != nil {
					return shutdown()
				}
				return batchOutcome{err: err.Error()}
			}
			return batchOutcome{completed: true}
		}
		if err != nil {
			return fail(err.Error())
		}
		if len(rows) >= batchMaxPackets || (len(rows) > 0 && size+len(p.Data) > batchMaxBytes) {
			if err := flush(ctx); err != nil {
				if ctx.Err() != nil {
					return shutdown()
				}
				return batchOutcome{err: err.Error()}
			}
		}
		row, err := decodeRow(p, an)
		if err != nil {
			return fail(err.Error())
		}
		rows = append(rows, row)
		size += len(row.Raw)
		state.add(row.Packet)
	}
}

// decodeRow decodes one captured packet into a row: the tree as JSON and a copy of the raw bytes, which the reader makes valid only until the next packet is read. The analyzer sees the decoded result before the row is stored. A panic in the pipeline becomes an error that fails the capture instead of the process.
func decodeRow(p *pcapfile.Packet, an *analyze.Analyzer) (row store.PacketRow, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("decode packet %d: panic: %v", p.Seq, v)
		}
	}()
	frame := model.Frame{Seq: p.Seq, Timestamp: p.Timestamp, CapLen: p.CapLen, WireLen: p.WireLen}
	res := decodePacket(p.Data, p.LinkType, frame)
	tree := model.MarshalNode(res.Tree)
	raw := append([]byte(nil), p.Data...)
	if an != nil {
		an.Observe(&res)
	}
	return store.PacketRow{Packet: res.Packet, Tree: tree, Raw: raw}, nil
}

// parseWarning describes the parts of a file that a parse left out.
func parseWarning(skips []pcapfile.Skip) string {
	parts := make([]string, 0, len(skips))
	for _, skip := range skips {
		parts = append(parts, fmt.Sprintf("file offset %d: %d bytes are not a packet record (capture length %d) and were skipped; reading resumed after them",
			skip.Offset, skip.Bytes, skip.Length))
	}
	return strings.Join(parts, "; ")
}

// finish writes a terminal status, the warning of a completed capture, and removes the upload file. It works with a fresh context so that a stopping service still records the state.
func (s *Service) finish(ctx context.Context, id int64, status model.CaptureStatus, message, warning string) {
	c := context.WithoutCancel(ctx)
	err := s.withBusy(c, func(c context.Context) error {
		if err := s.store.FinishCapture(c, id, status, message); err != nil {
			return err
		}
		if warning == "" {
			return nil
		}
		return s.store.SetCaptureWarning(c, id, warning)
	})
	if err != nil {
		slog.Error("ingest: finish capture", "capture", id, "status", status, "err", err)
		return
	}
	if err := os.Remove(s.uploadPath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("ingest: remove upload file", "capture", id, "err", err)
	}
}

// progress accumulates what the capture row reports about the packets stored so far.
type progress struct {
	packets   int64
	total     int64
	firstNS   int64
	lastNS    int64
	hasTS     bool
	protocols map[string]*model.ProtocolStat
}

// add counts one stored packet: its wire length, its timestamp into the time range and its protocol into the per-protocol totals.
func (p *progress) add(pkt model.Packet) {
	p.packets++
	p.total += pkt.WireLen
	ts := int64(pkt.TSNs)
	if !p.hasTS || ts < p.firstNS {
		p.firstNS = ts
	}
	if !p.hasTS || ts > p.lastNS {
		p.lastNS = ts
	}
	p.hasTS = true
	if p.protocols == nil {
		p.protocols = map[string]*model.ProtocolStat{}
	}
	stat := p.protocols[pkt.Protocol]
	if stat == nil {
		stat = &model.ProtocolStat{Name: pkt.Protocol}
		p.protocols[pkt.Protocol] = stat
	}
	stat.Packets++
	stat.Bytes += pkt.WireLen
}

// snapshot returns the counters for a progress update; protocols are sorted by packets descending, then by name.
func (p *progress) snapshot(bytesRead int64) store.CaptureProgress {
	list := make([]model.ProtocolStat, 0, len(p.protocols))
	for _, stat := range p.protocols {
		list = append(list, *stat)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Packets != list[j].Packets {
			return list[i].Packets > list[j].Packets
		}
		return list[i].Name < list[j].Name
	})
	out := store.CaptureProgress{BytesRead: bytesRead, PacketCount: p.packets, TotalBytes: p.total, Protocols: list}
	if p.hasTS {
		first, last := p.firstNS, p.lastNS
		out.FirstTSNs, out.LastTSNs = &first, &last
	}
	return out
}

type sleeper func(context.Context, time.Duration) error

// withBusy runs op and retries when SQLite reports the database busy or locked: after retry number n it waits 100ms × n, up to five retries.
func (s *Service) withBusy(ctx context.Context, op func(context.Context) error) error {
	return withBusyRetry(ctx, sleepContext, op)
}

func withBusyRetry(ctx context.Context, sleep sleeper, op func(context.Context) error) error {
	var err error
	for retry := 0; retry <= busyRetries; retry++ {
		err = op(ctx)
		if err == nil || !isBusy(err) || retry == busyRetries {
			return err
		}
		if sleepErr := sleep(ctx, time.Duration(retry+1)*busyBaseDelay); sleepErr != nil {
			return err
		}
	}
	return err
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// isBusy reports whether err is SQLite saying the database or a table is locked.
func isBusy(err error) bool {
	var e *sqlite.Error
	if errors.As(err, &e) {
		code := e.Code() & 0xff
		return code == sqlite3.SQLITE_BUSY || code == sqlite3.SQLITE_LOCKED
	}
	return false
}
