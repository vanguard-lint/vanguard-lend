package ca

import (
	"crypto/x509"
	"testing"
)

func TestLeafVerifiesAfterReload(t *testing.T) {
	a, err := New()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(raw)
	if err != nil {
		t.Fatal(err)
	}
	if b.NeedsRenewal() {
		t.Fatal("a new root asks for renewal")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(a.CertPEM()) {
		t.Fatal("CertPEM is not a certificate")
	}
	for _, host := range []string{"api.example.com", "127.0.0.1"} {
		c, err := b.Leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool}); err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if again, _ := b.Leaf(host); again != c {
			t.Fatal("the leaf was not reused")
		}
	}
}

func TestLoadRejectsGarbage(t *testing.T) {
	if _, err := Load([]byte("nope")); err == nil {
		t.Fatal("garbage was accepted")
	}
}
