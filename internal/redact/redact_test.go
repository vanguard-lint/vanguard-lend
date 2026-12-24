package redact

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
)

const secret = `s3cr3t/"value"+x`

func TestBodyMasksEverySpellingAtEveryChunkSize(t *testing.T) {
	spellings := []string{
		secret,
		base64.StdEncoding.EncodeToString([]byte(secret)),
		url.QueryEscape(secret),
		`s3cr3t/\"value\"+x`,
	}
	for _, s := range spellings {
		in := "head " + s + s + " mid s3cr3t " + s + " tail"
		want := strings.ReplaceAll(in, s, strings.Repeat("*", len(s)))
		readers := map[string]io.Reader{
			"whole": strings.NewReader(in), "bytes": iotest.OneByteReader(strings.NewReader(in)),
			"halves": iotest.HalfReader(strings.NewReader(in)), "data with EOF": iotest.DataErrReader(strings.NewReader(in)),
		}
		for name, r := range readers {
			got, err := io.ReadAll(New(secret).Body(io.NopCloser(r), nil))
			if err != nil || string(got) != want {
				t.Fatalf("%s: got %q, %v\nwant %q", name, got, err, want)
			}
		}
	}
}

func TestOverlappingOccurrencesStayMasked(t *testing.T) {
	// "abcab" ends with its own prefix, so the held tail is already secret.
	got, _ := io.ReadAll(New("abcab").Body(io.NopCloser(iotest.OneByteReader(strings.NewReader("abcabXabcabcab."))), nil))
	if string(got) != "*****X********." {
		t.Fatalf("got %q", got)
	}
}

func TestBodyReleasesDataThatCannotBeSecret(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	go func() { _, _ = pw.Write([]byte("data: 1\n\n")) }()
	buf := make([]byte, 64)
	n, err := New(secret).Body(pr, nil).Read(buf)
	if err != nil || string(buf[:n]) != "data: 1\n\n" {
		t.Fatalf("an open stream was held back: %q, %v", buf[:n], err)
	}
}

func TestReadErrorIsKept(t *testing.T) {
	r := io.MultiReader(strings.NewReader("x"), iotest.ErrReader(io.ErrUnexpectedEOF))
	got, err := io.ReadAll(New(secret).Body(io.NopCloser(r), nil))
	if string(got) != "x" || err != io.ErrUnexpectedEOF {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestHeader(t *testing.T) {
	h := http.Header{"X-Echo": {"Bearer " + secret}, "X-Other": {"plain"}}
	New(secret).Header(h)
	if strings.Contains(h.Get("X-Echo"), secret) || h.Get("X-Other") != "plain" {
		t.Fatalf("header = %v", h)
	}
}
