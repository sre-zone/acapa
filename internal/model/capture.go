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

import (
	"math"
	"time"
)

type CaptureStatus string

const (
	StatusQueued     CaptureStatus = "queued"
	StatusProcessing CaptureStatus = "processing"
	StatusCompleted  CaptureStatus = "completed"
	StatusFailed     CaptureStatus = "failed"
)

// Valid reports whether s is one of the defined statuses.
func (s CaptureStatus) Valid() bool {
	return s == StatusQueued || s == StatusProcessing || s == StatusCompleted || s == StatusFailed
}

// Active reports whether a capture is still queued or being parsed.
func (s CaptureStatus) Active() bool {
	return s == StatusQueued || s == StatusProcessing
}

type ProtocolStat struct {
	Name    string `json:"name"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

type Capture struct {
	ID           int64          `json:"id"`
	Name         string         `json:"name"`
	Filename     string         `json:"filename"`
	Status       CaptureStatus  `json:"status"`
	Error        string         `json:"error"`
	Warning      string         `json:"warning"` // what the parse left out of the file; set on completed captures only
	Size         int64          `json:"size"`
	SHA256       string         `json:"sha256"`
	Format       string         `json:"format"`
	LinkType     uint32         `json:"link_type"`
	LinkTypeName string         `json:"link_type_name"`
	PacketCount  int64          `json:"packet_count"`
	TotalBytes   int64          `json:"total_bytes"`
	BytesRead    int64          `json:"-"`
	Progress     float64        `json:"progress"`
	DurationS    float64        `json:"duration_s"`
	FirstTS      *NanoTime      `json:"first_ts"`
	LastTS       *NanoTime      `json:"last_ts"`
	Protocols    []ProtocolStat `json:"protocols"`
	CreatedAt    time.Time      `json:"created_at"`
	StartedAt    *time.Time     `json:"started_at"`
	FinishedAt   *time.Time     `json:"finished_at"`
}

// Progress is the fraction of the uploaded file read so far, from 0 to 1.
func Progress(c *Capture) float64 {
	switch {
	case c.Size <= 0:
		return 0
	case c.BytesRead >= c.Size:
		return 1
	default:
		return float64(c.BytesRead) / float64(c.Size)
	}
}

// DurationS is the span between the first and last stored packet, in seconds with 3 decimals.
func DurationS(c *Capture) float64 {
	if c.FirstTS == nil || c.LastTS == nil {
		return 0
	}
	return math.Round(c.LastTS.Sub(c.FirstTS.Time).Seconds()*1000) / 1000
}
