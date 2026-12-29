package pkcs8_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"testing"

	"github.com/youmark/pkcs8"
)

// Malformed encrypted keys must produce an error, not a panic from crypto/cipher.
func TestParseEncryptedKeyBadLengths(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("password")
	der, err := pkcs8.MarshalPrivateKey(priv, password, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pkcs8.ParsePKCS8PrivateKey(der, password); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}

	type scheme struct {
		Algorithm asn1.ObjectIdentifier
		IV        []byte
	}
	type pbes2 struct {
		KDF    asn1.RawValue
		Scheme scheme
	}
	type algID struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue
	}
	type outer struct {
		Alg  algID
		Data []byte
	}

	var o outer
	if _, err := asn1.Unmarshal(der, &o); err != nil {
		t.Fatal(err)
	}
	var p pbes2
	if _, err := asn1.Unmarshal(o.Alg.Parameters.FullBytes, &p); err != nil {
		t.Fatal(err)
	}

	rebuild := func(iv, data []byte) []byte {
		q := p
		q.Scheme.IV = iv
		pb, err := asn1.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		n := o
		n.Alg.Parameters = asn1.RawValue{FullBytes: pb}
		n.Data = data
		out, err := asn1.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	for name, in := range map[string][]byte{
		"short ciphertext": rebuild(p.Scheme.IV, o.Data[:len(o.Data)-1]),
		"empty ciphertext": rebuild(p.Scheme.IV, nil),
		"short IV":         rebuild(p.Scheme.IV[:len(p.Scheme.IV)-1], o.Data),
		"empty IV":         rebuild(nil, o.Data),
		"long IV":          rebuild(append(append([]byte{}, p.Scheme.IV...), 0), o.Data),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := pkcs8.ParsePKCS8PrivateKey(in, password); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}
