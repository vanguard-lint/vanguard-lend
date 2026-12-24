// Package redact masks secret values in data an upstream sends back.
package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
)

// Masker replaces each known spelling of a secret with asterisks of the same
// length, so Content-Length stays valid.
type Masker struct {
	patterns [][]byte
	longest  int
}

// New builds a masker for the given values. Each value is also masked in its
// base64, URL-escaped and JSON-escaped spelling.
func New(values ...string) *Masker {
	m := &Masker{}
	for _, v := range values {
		if v == "" {
			continue
		}
		quoted, _ := json.Marshal(v)
		for _, s := range []string{
			v,
			base64.StdEncoding.EncodeToString([]byte(v)),
			base64.RawURLEncoding.EncodeToString([]byte(v)),
			url.QueryEscape(v),
			url.PathEscape(v),
			string(quoted[1 : len(quoted)-1]),
		} {
			p := []byte(s)
			if !slices.ContainsFunc(m.patterns, func(q []byte) bool { return bytes.Equal(p, q) }) {
				m.patterns = append(m.patterns, p)
				m.longest = max(m.longest, len(p))
			}
		}
	}
	return m
}

// mask overwrites every occurrence in out, searching the untouched src.
// It returns the end of the last occurrence.
func (m *Masker) mask(out, src []byte) int {
	end := 0
	for _, p := range m.patterns {
		for from := 0; ; {
			i := bytes.Index(src[from:], p)
			if i < 0 {
				break
			}
			at := from + i
			for j := at; j < at+len(p); j++ {
				out[j] = '*'
			}
			end = max(end, at+len(p))
			from = at + 1
		}
	}
	return end
}

// String masks a complete value.
func (m *Masker) String(s string) string {
	out := []byte(s)
	m.mask(out, []byte(s))
	return string(out)
}

// Header masks every value in place.
func (m *Masker) Header(h http.Header) {
	for _, values := range h {
		for i, v := range values {
			values[i] = m.String(v)
		}
	}
}

// partial returns the length of the longest suffix of b that could be the
// start of a pattern.
func (m *Masker) partial(b []byte) int {
	for n := min(len(b), m.longest-1); n > 0; n-- {
		tail := b[len(b)-n:]
		for _, p := range m.patterns {
			if n < len(p) && bytes.HasPrefix(p, tail) {
				return n
			}
		}
	}
	return 0
}

// Body wraps a response body. It releases data as soon as it cannot be part
// of a secret, so event streams keep flowing. onEOF runs once at the end of
// the stream, when trailers are known.
func (m *Masker) Body(rc io.ReadCloser, onEOF func()) io.ReadCloser {
	return &body{masker: m, src: rc, onEOF: onEOF}
}

type body struct {
	masker *Masker
	src    io.ReadCloser
	onEOF  func()
	raw    []byte // held bytes, unmasked
	hidden int    // leading bytes of raw that belong to a masked occurrence
	ready  []byte // masked bytes waiting for the reader
	err    error
}

func (b *body) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(b.ready) == 0 {
		if b.err != nil {
			return 0, b.err
		}
		b.fill()
	}
	n := copy(p, b.ready)
	b.ready = b.ready[n:]
	return n, nil
}

func (b *body) fill() {
	chunk := make([]byte, 32<<10)
	n, err := b.src.Read(chunk)
	b.raw = append(b.raw, chunk[:n]...)

	hold := b.masker.partial(b.raw)
	if err != nil {
		b.err, hold = err, 0
		if err == io.EOF && b.onEOF != nil {
			b.onEOF()
			b.onEOF = nil
		}
	}
	out := bytes.Clone(b.raw)
	for i := range b.hidden {
		out[i] = '*'
	}
	end := max(b.masker.mask(out, b.raw), b.hidden)
	release := len(b.raw) - hold
	b.ready = out[:release]
	b.raw = bytes.Clone(b.raw[release:])
	b.hidden = max(0, end-release)
}

func (b *body) Close() error { return b.src.Close() }
