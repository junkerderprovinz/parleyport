package bech32

import (
	"strings"
	"testing"

	"filippo.io/age"
)

func TestEncodeMatchesTheReferenceVectors(t *testing.T) {
	for _, want := range []string{
		"A12UEL5L",
		"ABCDEF1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LMQQQXW",
	} {
		hrp, data, _ := strings.Cut(strings.ToLower(want), "1")
		var raw []byte
		for _, c := range data[:len(data)-6] {
			raw = append(raw, byte(strings.IndexRune(charset, c)))
		}
		if got := encodeValues(hrp, raw); got != want {
			t.Errorf("Encode(%q) = %q, want %q", hrp, got, want)
		}
	}
}

// encodeValues is Encode for values that are already five bits each.
func encodeValues(hrp string, values []byte) string {
	var b strings.Builder
	b.WriteString(hrp + "1")
	for _, v := range append(values, checksum(hrp, values)...) {
		b.WriteByte(charset[v])
	}
	return strings.ToUpper(b.String())
}

func TestAgeReadsAnEncodedSecretKey(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i * 7)
	}
	text := Encode("AGE-SECRET-KEY-PQ-", key)
	id, err := age.ParseHybridIdentity(text)
	if err != nil {
		t.Fatalf("age does not read the key: %v", err)
	}
	if id.String() != text {
		t.Errorf("age writes %s back for %s", id.String(), text)
	}
}
