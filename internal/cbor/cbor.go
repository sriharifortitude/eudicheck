// Package cbor reads CBOR (RFC 8949) as mdoc verification needs it: every item keeps the
// bytes it was encoded as, since ISO/IEC 18013-5 hashes and signs encoded items; maps may
// not repeat a key; text must be UTF-8; lengths must be definite. It also writes the few
// structures a verifier builds itself, in preferred (shortest) form.
package cbor

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// Major types.
const (
	Uint   = 0
	Neg    = 1
	Bytes  = 2
	Text   = 3
	Array  = 4
	Map    = 5
	Tag    = 6
	Simple = 7
)

// MaxDepth is how deeply items may nest; an mdoc response nests about eight deep.
const MaxDepth = 32

// Item is one decoded data item.
type Item struct {
	Major byte
	Raw   []byte // the item's encoding, as received

	Uint   uint64 // the argument of an integer; for Neg the value is -1 - Uint
	Bytes  []byte
	Text   string
	Array  []*Item
	Map    []Pair
	Tag    uint64
	Inner  *Item   // a tag's content
	Simple byte    // 20 false, 21 true, 22 null, 23 undefined
	Float  float64 // for a float (Simple holds 25, 26 or 27)
}

type Pair struct{ Key, Value *Item }

// Decode reads exactly one item from data.
func Decode(data []byte) (*Item, error) {
	d := &decoder{data: data}
	it, err := d.item(0)
	if err != nil {
		return nil, err
	}
	if d.pos != len(data) {
		return nil, fmt.Errorf("%d bytes after the CBOR item", len(data)-d.pos)
	}
	return it, nil
}

type decoder struct {
	data []byte
	pos  int
}

func (d *decoder) fail(format string, args ...any) error {
	return fmt.Errorf("CBOR at byte %d: %s", d.pos, fmt.Sprintf(format, args...))
}

func (d *decoder) head() (major, info byte, arg uint64, err error) {
	if d.pos >= len(d.data) {
		return 0, 0, 0, d.fail("unexpected end")
	}
	b := d.data[d.pos]
	d.pos++
	major, info = b>>5, b&0x1f
	n := 0
	switch {
	case info < 24:
		return major, info, uint64(info), nil
	case info == 24:
		n = 1
	case info == 25:
		n = 2
	case info == 26:
		n = 4
	case info == 27:
		n = 8
	case info == 31:
		return 0, 0, 0, d.fail("indefinite lengths are not accepted")
	default:
		return 0, 0, 0, d.fail("reserved additional information %d", info)
	}
	if len(d.data)-d.pos < n {
		return 0, 0, 0, d.fail("unexpected end")
	}
	buf := make([]byte, 8)
	copy(buf[8-n:], d.data[d.pos:d.pos+n])
	d.pos += n
	return major, info, binary.BigEndian.Uint64(buf), nil
}

// length checks that n more bytes (or items, each at least one byte) can be in the input,
// before anything that size is made.
func (d *decoder) length(n uint64) (int, error) {
	if n > uint64(len(d.data)-d.pos) {
		return 0, d.fail("a length of %d, past the end of the data", n)
	}
	return int(n), nil
}

func (d *decoder) item(depth int) (*Item, error) {
	if depth > MaxDepth {
		return nil, d.fail("nested more than %d deep", MaxDepth)
	}
	start := d.pos
	major, info, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	it := &Item{Major: major}
	switch major {
	case Uint, Neg:
		it.Uint = arg
	case Bytes, Text:
		n, err := d.length(arg)
		if err != nil {
			return nil, err
		}
		b := d.data[d.pos : d.pos+n]
		d.pos += n
		if major == Text {
			if !utf8.Valid(b) {
				return nil, d.fail("text that is not UTF-8")
			}
			it.Text = string(b)
		} else {
			it.Bytes = b
		}
	case Array:
		n, err := d.length(arg)
		if err != nil {
			return nil, err
		}
		it.Array = make([]*Item, 0, n)
		for i := 0; i < n; i++ {
			e, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			it.Array = append(it.Array, e)
		}
	case Map:
		n, err := d.length(arg)
		if err != nil {
			return nil, err
		}
		it.Map = make([]Pair, 0, n)
		seen := map[string]bool{}
		for i := 0; i < n; i++ {
			k, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			if seen[string(k.Raw)] {
				return nil, d.fail("a map has the key %s twice", k)
			}
			seen[string(k.Raw)] = true
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			it.Map = append(it.Map, Pair{k, v})
		}
	case Tag:
		it.Tag = arg
		inner, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		it.Inner = inner
	case Simple:
		switch info {
		case 25:
			it.Float = halfFloat(uint16(arg))
		case 26:
			it.Float = float64(math.Float32frombits(uint32(arg)))
		case 27:
			it.Float = math.Float64frombits(arg)
		case 24:
			if arg < 32 {
				return nil, d.fail("simple value %d in two bytes", arg)
			}
		}
		it.Simple = byte(arg)
		if info >= 25 {
			it.Simple = info
		}
	}
	it.Raw = d.data[start:d.pos]
	return it, nil
}

func halfFloat(h uint16) float64 {
	exp, frac := int(h>>10)&0x1f, float64(h&0x3ff)
	var v float64
	switch exp {
	case 0:
		v = math.Ldexp(frac, -24)
	case 31:
		if frac == 0 {
			v = math.Inf(1)
		} else {
			v = math.NaN()
		}
	default:
		v = math.Ldexp(frac+1024, exp-25)
	}
	if h&0x8000 != 0 {
		v = -v
	}
	return v
}

// Int returns an integer's value, if it fits an int64.
func (it *Item) Int() (int64, bool) {
	switch {
	case it == nil:
		return 0, false
	case it.Major == Uint && it.Uint <= math.MaxInt64:
		return int64(it.Uint), true
	case it.Major == Neg && it.Uint <= math.MaxInt64:
		return -1 - int64(it.Uint), true
	}
	return 0, false
}

// IsText reports whether the item is a text string.
func (it *Item) IsText() bool { return it != nil && it.Major == Text }

// IsBytes reports whether the item is a byte string.
func (it *Item) IsBytes() bool { return it != nil && it.Major == Bytes }

// IsNull reports whether the item is null.
func (it *Item) IsNull() bool { return it != nil && it.Major == Simple && it.Simple == 22 }

// Bool returns a boolean's value.
func (it *Item) Bool() (bool, bool) {
	if it == nil || it.Major != Simple || (it.Simple != 20 && it.Simple != 21) {
		return false, false
	}
	return it.Simple == 21, true
}

// Elements returns an array's items, or nil for anything else.
func (it *Item) Elements() []*Item {
	if it == nil || it.Major != Array {
		return nil
	}
	return it.Array
}

// Get returns the value of a map's text key, or nil.
func (it *Item) Get(key string) *Item {
	if it == nil || it.Major != Map {
		return nil
	}
	for _, p := range it.Map {
		if p.Key.Major == Text && p.Key.Text == key {
			return p.Value
		}
	}
	return nil
}

// GetInt returns the value of a map's integer key, or nil.
func (it *Item) GetInt(key int64) *Item {
	if it == nil || it.Major != Map {
		return nil
	}
	for _, p := range it.Map {
		if k, ok := p.Key.Int(); ok && k == key {
			return p.Value
		}
	}
	return nil
}

// Embedded reads the item a tag 24 holds: "encoded CBOR data item" (RFC 8949 Section 3.4.5.1),
// a byte string whose content is itself one CBOR item.
func (it *Item) Embedded() (*Item, error) {
	if it == nil || it.Major != Tag || it.Tag != 24 || !it.Inner.IsBytes() {
		return nil, errors.New("not an embedded CBOR item (tag 24 holding a byte string)")
	}
	return Decode(it.Inner.Bytes)
}

func (it *Item) String() string {
	switch it.Major {
	case Uint:
		return fmt.Sprint(it.Uint)
	case Neg:
		return fmt.Sprintf("-%d", it.Uint+1)
	case Text:
		return fmt.Sprintf("%q", it.Text)
	case Bytes:
		return fmt.Sprintf("h'%x'", it.Bytes)
	case Tag:
		return fmt.Sprintf("%d(%s)", it.Tag, it.Inner)
	case Array:
		return fmt.Sprintf("[%d items]", len(it.Array))
	case Map:
		return fmt.Sprintf("{%d entries}", len(it.Map))
	}
	switch it.Simple {
	case 20:
		return "false"
	case 21:
		return "true"
	case 22:
		return "null"
	case 23:
		return "undefined"
	case 25, 26, 27:
		return fmt.Sprint(it.Float)
	}
	return fmt.Sprintf("simple(%d)", it.Simple)
}

// Encoding: the heads, in their shortest form, and items built from encoded parts.

func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n <= math.MaxUint8:
		return []byte{major<<5 | 24, byte(n)}
	case n <= math.MaxUint16:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	case n <= math.MaxUint32:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	}
	return binary.BigEndian.AppendUint64([]byte{major<<5 | 27}, n)
}

// EncodeBytes encodes a byte string.
func EncodeBytes(b []byte) []byte { return append(head(Bytes, uint64(len(b))), b...) }

// EncodeText encodes a text string.
func EncodeText(s string) []byte { return append(head(Text, uint64(len(s))), s...) }

// EncodeArray encodes an array of items already encoded.
func EncodeArray(items ...[]byte) []byte {
	return append(head(Array, uint64(len(items))), bytes.Join(items, nil)...)
}

// EncodeInt encodes an integer.
func EncodeInt(n int64) []byte {
	if n < 0 {
		return head(Neg, uint64(-1-n))
	}
	return head(Uint, uint64(n))
}

// EncodeMap encodes a map from keys and values already encoded, in the order given.
func EncodeMap(kv ...[]byte) []byte {
	return append(head(Map, uint64(len(kv)/2)), bytes.Join(kv, nil)...)
}

// EncodeTag wraps an encoded item in a tag.
func EncodeTag(tag uint64, item []byte) []byte { return append(head(Tag, tag), item...) }

// EncodeTag24 wraps an encoded item as an embedded CBOR item: 24(bstr).
func EncodeTag24(item []byte) []byte { return append(head(Tag, 24), EncodeBytes(item)...) }

// Null is null's encoding.
var Null = []byte{0xf6}
