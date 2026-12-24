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

package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestCaptureWarningIsExposed(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	const warning = "file offset 24: 817 bytes are not a packet record and were skipped"
	if err := st.SetCaptureWarning(context.Background(), c.ID, warning); err != nil {
		t.Fatal(err)
	}
	h := api.Routes()

	var capture model.Capture
	res := call(t, h, http.MethodGet, "/api/v1/captures/"+id(c.ID))
	decode(t, res, &capture)
	if res.status != http.StatusOK || capture.Status != model.StatusCompleted || capture.Error != "" || capture.Warning != warning {
		t.Errorf("capture = %d status %q error %q warning %q; want the completed capture with its warning", res.status, capture.Status, capture.Error, capture.Warning)
	}
	var list model.Page[model.Capture]
	res = call(t, h, http.MethodGet, "/api/v1/captures")
	decode(t, res, &list)
	if res.status != http.StatusOK || len(list.Items) != 1 || list.Items[0].Warning != warning {
		t.Errorf("captures = %d %+v; want the warning in the list", res.status, list.Items)
	}
}
