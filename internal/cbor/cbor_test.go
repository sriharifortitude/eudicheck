package cbor

import (
	"bytes"
	"encoding/hex"
	"math"
	"strings"
	"testing"
)

func dec(t *testing.T, h string) *Item {
	t.Helper()
	b, _ := hex.DecodeString(h)
	it, err := Decode(b)
	if err != nil {
		t.Fatalf("%s: %v", h, err)
	}
	return it
}

// Examples from RFC 8949 Appendix A.
func TestRFC8949Examples(t *testing.T) {
	ints := map[string]int64{"00": 0, "17": 23, "1818": 24, "1903e8": 1000, "1a000f4240": 1000000, "20": -1, "3863": -100, "3903e7": -1000,
		"1b7fffffffffffffff": math.MaxInt64, "3b7fffffffffffffff": math.MinInt64}
	for h, want := range ints {
		if got, ok := dec(t, h).Int(); !ok || got != want {
			t.Errorf("%s: %d %v, want %d", h, got, ok, want)
		}
	}
	// Integers beyond int64 decode, but are not an int64.
	if _, ok := dec(t, "1bffffffffffffffff").Int(); ok {
		t.Error("2^64-1 as an int64")
	}
	floats := map[string]float64{"f90000": 0, "f93c00": 1, "f97bff": 65504, "f90001": 5.960464477539063e-8, "f9c400": -4, "fa47c35000": 100000, "fb3ff199999999999a": 1.1}
	for h, want := range floats {
		if got := dec(t, h).Float; got != want {
			t.Errorf("%s: %v, want %v", h, got, want)
		}
	}
	if f := dec(t, "f97c00").Float; !math.IsInf(f, 1) {
		t.Errorf("Infinity: %v", f)
	}
	if f := dec(t, "f97e00").Float; !math.IsNaN(f) {
		t.Errorf("NaN: %v", f)
	}
	if s := dec(t, "6449455446").Text; s != "IETF" {
		t.Errorf("text %q", s)
	}
	if s := dec(t, "62c3bc").Text; s != "\u00fc" {
		t.Errorf("text %q", s)
	}
	if b := dec(t, "4401020304").Bytes; !bytes.Equal(b, []byte{1, 2, 3, 4}) {
		t.Errorf("bytes %x", b)
	}
	m := dec(t, "a26161016162820203")
	if a, _ := m.Get("a").Int(); a != 1 || len(m.Get("b").Elements()) != 2 {
		t.Errorf("map %v", m)
	}
	if it := dec(t, "c074323031332d30332d32315432303a30343a30305a"); it.Tag != 0 || it.Inner.Text != "2013-03-21T20:04:00Z" {
		t.Errorf("tag 0: %v", it)
	}
	for h, want := range map[string]string{"f4": "false", "f5": "true", "f6": "null", "f7": "undefined", "f0": "simple(16)", "f8ff": "simple(255)"} {
		if got := dec(t, h).String(); got != want {
			t.Errorf("%s: %s, want %s", h, got, want)
		}
	}
	if v, ok := dec(t, "f5").Bool(); !ok || !v {
		t.Error("true")
	}
	if !dec(t, "f6").IsNull() {
		t.Error("null")
	}
}

func TestRefused(t *testing.T) {
	for h, want := range map[string]string{
		"":                              "unexpected end",
		"19":                            "unexpected end",
		"5f42010243030405ff":            "indefinite",
		"9fff":                          "indefinite",
		"bf6161f5ff":                    "indefinite",
		"a2616101616102":                "twice",
		"a201010102":                    "twice",
		"62c328":                        "UTF-8",
		"5a00010000":                    "past the end",
		"9a00010000":                    "past the end",
		"8201440102":                    "past the end", // 4 bytes declared, 2 left
		"1c":                            "reserved",
		"f818":                          "simple value 24",
		"0000":                          "after the CBOR item",
		strings.Repeat("81", 40) + "00": "nested",
	} {
		b, _ := hex.DecodeString(h)
		if _, err := Decode(b); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", h, err, want)
		}
	}
}

func TestRaw(t *testing.T) {
	// {"a": 1, "b": [24(h'1903e8'), 4]}: each item keeps the bytes it was read from.
	it := dec(t, "a2616101616282d818431903e804")
	b := it.Get("b")
	if hex.EncodeToString(b.Raw) != "82d818431903e804" {
		t.Errorf("b: %x", b.Raw)
	}
	emb := b.Array[0]
	if hex.EncodeToString(emb.Raw) != "d818431903e8" {
		t.Errorf("embedded: %x", emb.Raw)
	}
	inner, err := emb.Embedded()
	if n, _ := inner.Int(); err != nil || n != 1000 || hex.EncodeToString(inner.Raw) != "1903e8" {
		t.Errorf("embedded item: %v %v", inner, err)
	}
}

func TestEmbedded(t *testing.T) {
	// 24(h'01'): one item, 1.
	if inner, err := dec(t, "d8184101").Embedded(); err != nil || inner.Uint != 1 {
		t.Errorf("%v %v", inner, err)
	}
	// 24(h'0102'): two items, not one.
	if _, err := dec(t, "d818420102").Embedded(); err == nil {
		t.Error("two items embedded")
	}
	// Not tag 24.
	if _, err := dec(t, "d8194101").Embedded(); err == nil {
		t.Error("tag 25 read as embedded")
	}
}

func TestEncode(t *testing.T) {
	for want, got := range map[string][]byte{
		"00":                 EncodeInt(0),
		"17":                 EncodeInt(23),
		"1818":               EncodeInt(24),
		"1903e8":             EncodeInt(1000),
		"20":                 EncodeInt(-1),
		"3903e7":             EncodeInt(-1000),
		"1b000000e8d4a51000": EncodeInt(1000000000000),
		"6449455446":         EncodeText("IETF"),
		"40":                 EncodeBytes(nil),
		"83010203":           EncodeArray(EncodeInt(1), EncodeInt(2), EncodeInt(3)),
		"a1616101":           EncodeMap(EncodeText("a"), EncodeInt(1)),
		"d8184101":           EncodeTag24(EncodeInt(1)),
		"c074323031332d30332d32315432303a30343a30305a": EncodeTag(0, EncodeText("2013-03-21T20:04:00Z")),
	} {
		if hex.EncodeToString(got) != want {
			t.Errorf("%x, want %s", got, want)
		}
	}
	long := EncodeBytes(make([]byte, 70000))
	if hex.EncodeToString(long[:5]) != "5a00011170" {
		t.Errorf("%x", long[:5])
	}
}

func FuzzDecode(f *testing.F) {
	for _, h := range []string{"a26161016162820203", "d8184101", "f97e00", "c074323031332d30332d32315432303a30343a30305a", "84f6f6f6f6"} {
		b, _ := hex.DecodeString(h)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		it, err := Decode(data)
		if err != nil {
			return
		}
		if !bytes.Equal(it.Raw, data) {
			t.Fatalf("Raw %x of %x", it.Raw, data)
		}
		// Every item's Raw decodes on its own to the same item.
		var walk func(*Item)
		walk = func(x *Item) {
			again, err := Decode(x.Raw)
			if err != nil || again.String() != x.String() {
				t.Fatalf("%x: %v", x.Raw, err)
			}
			for _, e := range x.Array {
				walk(e)
			}
			for _, p := range x.Map {
				walk(p.Key)
				walk(p.Value)
			}
			if x.Inner != nil {
				walk(x.Inner)
			}
		}
		walk(it)
	})
}
