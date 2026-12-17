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

package security

import (
	"fmt"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

// BuildCaseExport selects the alerts referenced by c (preserving engine alert order), applying triage status/notes.
func BuildCaseExport(c model.Case, all []model.Alert, triage map[string]model.AlertTriage) model.CaseExport {
	triaged := applyTriage(all, triage)
	wanted := make(map[string]bool, len(c.AlertIDs))
	for _, id := range c.AlertIDs {
		wanted[id] = true
	}
	selected := []model.Alert{}
	seen := map[string]bool{}
	for _, a := range triaged {
		if wanted[a.ID] && !seen[a.ID] {
			selected = append(selected, a)
			seen[a.ID] = true
		}
	}
	if c.AlertIDs == nil {
		c.AlertIDs = []string{}
	}
	return model.CaseExport{Case: c, Alerts: selected}
}

func formatNano(t model.NanoTime) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// inlineMarkdown collapses embedded line breaks so interpolated values stay on one line.
func inlineMarkdown(s string) string {
	return strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(strings.TrimSpace(s))
}

// FormatCaseMarkdown renders a Markdown evidence report of a case and its alerts.
func FormatCaseMarkdown(export model.CaseExport) string {
	var b strings.Builder
	c := export.Case
	fmt.Fprintf(&b, "# Case: %s\n\n", inlineMarkdown(c.Title))
	fmt.Fprintf(&b, "- Capture: #%d\n", c.CaptureID)
	fmt.Fprintf(&b, "- Case ID: %d\n", c.ID)
	fmt.Fprintf(&b, "- Alerts: %d\n", len(export.Alerts))
	fmt.Fprintf(&b, "- Created: %s\n", formatNano(c.CreatedAt))
	fmt.Fprintf(&b, "- Updated: %s\n", formatNano(c.UpdatedAt))
	if c.Note != "" {
		fmt.Fprintf(&b, "- Note: %s\n", inlineMarkdown(c.Note))
	}
	b.WriteString("\n## Alerts\n")
	if len(export.Alerts) == 0 {
		b.WriteString("\n_No alerts in this case._\n")
		return b.String()
	}
	for i, a := range export.Alerts {
		fmt.Fprintf(&b, "\n### %d. [%s] %s (%s)\n", i+1, strings.ToUpper(a.Severity), inlineMarkdown(a.Title), a.RuleID)
		fmt.Fprintf(&b, "- Status: %s\n", a.Status)
		if a.Note != "" {
			fmt.Fprintf(&b, "- Triage note: %s\n", inlineMarkdown(a.Note))
		}
		fmt.Fprintf(&b, "- ATT&CK: %s %s (%s)\n", a.Technique, a.TechniqueName, a.Tactic)
		fmt.Fprintf(&b, "- Kill chain: %s\n", a.KillChain)
		fmt.Fprintf(&b, "- Description: %s\n", inlineMarkdown(a.Description))
		fmt.Fprintf(&b, "- Remediation: %s\n", inlineMarkdown(a.Remediation))
		if a.EvidenceSeq > 0 {
			fmt.Fprintf(&b, "- Evidence packet: #%d\n", a.EvidenceSeq)
		}
		filter := strings.ReplaceAll(inlineMarkdown(a.Filter), "`", "'")
		fmt.Fprintf(&b, "- Filter: `%s`\n", filter)
		if len(a.Entities) > 0 {
			parts := make([]string, 0, len(a.Entities))
			for _, e := range a.Entities {
				parts = append(parts, inlineMarkdown(e.Kind)+":"+inlineMarkdown(e.Value))
			}
			fmt.Fprintf(&b, "- Entities: %s\n", strings.Join(parts, ", "))
		}
	}
	return b.String()
}
