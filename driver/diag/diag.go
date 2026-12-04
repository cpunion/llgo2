// Package diag provides structured, multi-span compiler diagnostics with
// stable error codes, machine-applicable text edits, plain Go-compatible
// formatting, and JSON serialization for coding agents / MCP tooling.
package diag

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Severity classifies a diagnostic message.
type Severity uint8

const (
	SeverityError Severity = iota
	SeverityWarning
	SeverityNote
)

func (s Severity) String() string {
	switch s {
	case SeverityWarning:
		return "warning"
	case SeverityNote:
		return "note"
	default:
		return "error"
	}
}

// Span identifies a source range within a file.
type Span struct {
	File      string `json:"file"`
	StartLine uint32 `json:"start_line"`
	StartCol  uint32 `json:"start_col"`
	EndLine   uint32 `json:"end_line,omitempty"`
	EndCol    uint32 `json:"end_col,omitempty"`
}

// Label annotates a secondary or primary span in a diagnostic.
type Label struct {
	Span    Span   `json:"span"`
	Message string `json:"message"`
	Primary bool   `json:"primary,omitempty"`
}

// TextEdit describes a machine-applicable source fix.
type TextEdit struct {
	Span        Span   `json:"span"`
	Replacement string `json:"replacement"`
}

// Diagnostic is one structured compiler diagnostic.
type Diagnostic struct {
	Code     string     `json:"code"`
	Severity Severity   `json:"severity"`
	Message  string     `json:"message"`
	Span     Span       `json:"span"`
	Labels   []Label    `json:"labels,omitempty"`
	Fixes    []TextEdit `json:"fixes,omitempty"`
}

// FormatPlain formats d in standard Go-compatible "file:line:col: message" form.
func (d Diagnostic) FormatPlain() string {
	if d.Span.File == "" {
		return fmt.Sprintf("[%s] %s", d.Code, d.Message)
	}
	if d.Span.StartCol > 0 {
		return fmt.Sprintf("%s:%d:%d: %s [%s]", d.Span.File, d.Span.StartLine, d.Span.StartCol, d.Message, d.Code)
	}
	return fmt.Sprintf("%s:%d: %s [%s]", d.Span.File, d.Span.StartLine, d.Message, d.Code)
}

// Bag collects diagnostics across compilation phases.
type Bag struct {
	Items []Diagnostic
}

func (b *Bag) Add(d Diagnostic) {
	b.Items = append(b.Items, d)
}

func (b *Bag) Errorf(code string, span Span, format string, args ...any) {
	b.Add(Diagnostic{
		Code:     code,
		Severity: SeverityError,
		Message:  fmt.Sprintf(format, args...),
		Span:     span,
	})
}

func (b *Bag) Warnf(code string, span Span, format string, args ...any) {
	b.Add(Diagnostic{
		Code:     code,
		Severity: SeverityWarning,
		Message:  fmt.Sprintf(format, args...),
		Span:     span,
	})
}

func (b *Bag) HasErrors() bool {
	for _, it := range b.Items {
		if it.Severity == SeverityError {
			return true
		}
	}
	return false
}

func (b *Bag) Error() string {
	var parts []string
	for _, it := range b.Items {
		if it.Severity == SeverityError {
			parts = append(parts, it.FormatPlain())
		}
	}
	return strings.Join(parts, "\n")
}

func (b *Bag) MarshalJSON() ([]byte, error) {
	return json.Marshal(b.Items)
}
