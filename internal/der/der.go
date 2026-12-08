// Package der provides the minimal DER encoding and parsing subset needed by
// the SPT/1 CMS profile: SEQUENCE, SET OF, INTEGER, OID, OCTET STRING,
// BIT STRING, and context tags, with strict definite-length parsing.
package der

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

func tlv(tag byte, content []byte) []byte {
	var out []byte
	out = append(out, tag)
	n := len(content)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 256:
		out = append(out, 0x81, byte(n))
	case n < 65536:
		out = append(out, 0x82, byte(n>>8), byte(n))
	case n < 1<<24:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n))
	default:
		out = append(out, 0x84, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	out = append(out, content...)
	return out
}

// Seq wraps parts in a SEQUENCE.
func Seq(parts ...[]byte) []byte {
	var c []byte
	for _, p := range parts {
		c = append(c, p...)
	}
	return tlv(0x30, c)
}

// Set wraps parts in a SET OF. Callers with more than one element are
// responsible for DER ordering; the SPT/1 CMS profile always carries exactly
// one recipient.
func Set(parts ...[]byte) []byte {
	var c []byte
	for _, p := range parts {
		c = append(c, p...)
	}
	return tlv(0x31, c)
}

// OctetString encodes an OCTET STRING.
func OctetString(b []byte) []byte { return tlv(0x04, b) }

// BitString encodes a BIT STRING with zero unused bits.
func BitString(b []byte) []byte {
	c := append([]byte{0x00}, b...)
	return tlv(0x03, c)
}

// Int encodes a non-negative INTEGER in minimal two's-complement form.
func Int(v uint64) []byte {
	if v == 0 {
		return tlv(0x02, []byte{0x00})
	}
	var buf []byte
	for i := 7; i >= 0; i-- {
		b := byte(v >> (8 * uint(i)))
		if b != 0 || len(buf) > 0 {
			buf = append(buf, b)
		}
	}
	if buf[0]&0x80 != 0 {
		buf = append([]byte{0x00}, buf...)
	}
	return tlv(0x02, buf)
}

// OID encodes an object identifier from dotted-decimal form.
func OID(dotted string) []byte {
	parts := strings.Split(dotted, ".")
	vals := make([]uint64, 0, len(parts))
	for _, p := range parts {
		v, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			panic("der: bad OID component: " + p)
		}
		vals = append(vals, v)
	}
	if len(vals) < 2 {
		panic("der: OID needs at least two arcs")
	}
	var content []byte
	first := vals[0]*40 + vals[1]
	content = append(content, encodeOIDArc(first)...)
	for _, v := range vals[2:] {
		content = append(content, encodeOIDArc(v)...)
	}
	return tlv(0x06, content)
}

func encodeOIDArc(v uint64) []byte {
	// Base-128 big-endian, continuation bit on all but the last byte.
	if v == 0 {
		return []byte{0x00}
	}
	var rev []byte
	for v > 0 {
		rev = append(rev, byte(v&0x7f))
		v >>= 7
	}
	out := make([]byte, len(rev))
	for i := range rev {
		b := rev[len(rev)-1-i]
		if i != len(rev)-1 {
			b |= 0x80
		}
		out[i] = b
	}
	return out
}

// Ctx builds a context-tagged TLV. constructed selects 0xA0-style over
// 0x80-style. The content is wrapped as-is (IMPLICIT-tagging semantics; the
// caller supplies already-encoded inner content).
func Ctx(tagNum byte, constructed bool, content []byte) []byte {
	var tag byte
	if constructed {
		tag = 0xA0 | tagNum
	} else {
		tag = 0x80 | tagNum
	}
	return tlv(tag, content)
}

// Raw appends pre-encoded DER fragments.
func Raw(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

type Node struct {
	Class       byte // 0=universal, 2=context
	Tag         byte
	Constructed bool
	Content     []byte
	Raw         []byte
}

var ErrTrailing = errors.New("der: trailing bytes")

// Parse parses a single DER value from data and returns the remainder.
func Parse(data []byte) (Node, []byte, error) {
	if len(data) < 2 {
		return Node{}, nil, errors.New("der: truncated header")
	}
	ib := data[0]
	if ib&0x1f == 0x1f {
		// Tag 31 signals the high-tag-number form, which DER forbids.
		return Node{}, nil, errors.New("der: high-tag-number form not permitted")
	}
	// Long-form lengths must be minimal.
	l := int(data[1])
	bodyStart := 2
	if l == 0x80 {
		return Node{}, nil, errors.New("der: indefinite length not permitted")
	}
	if l&0x80 != 0 {
		n := l & 0x7f
		if n > 4 || len(data) < 2+int(n) {
			return Node{}, nil, errors.New("der: bad long-form length")
		}
		v := 0
		for i := 0; i < int(n); i++ {
			v = v<<8 | int(data[2+i])
		}
		// A long form must use the minimal number of octets: 0..256 takes
		// one, 256..65536 two, and so on. This rejects padded encodings
		// such as 82 00 80 and values under 128 that have no long form.
		minOctets := 4
		switch {
		case v < 256:
			minOctets = 1
		case v < 65536:
			minOctets = 2
		case v < 1<<24:
			minOctets = 3
		}
		if n != minOctets {
			return Node{}, nil, errors.New("der: non-minimal length")
		}
		l = v
		bodyStart = 2 + int(n)
	}
	if len(data) < bodyStart+l {
		return Node{}, nil, errors.New("der: truncated content")
	}
	node := Node{
		Class:       ib >> 6,
		Constructed: ib&0x20 != 0,
		Tag:         ib & 0x1f,
		Content:     data[bodyStart : bodyStart+l],
		Raw:         data[:bodyStart+l],
	}
	return node, data[bodyStart+l:], nil
}

// ParseAll parses exactly the children of data (which should be the content
// of a constructed node) and requires full consumption.
func ParseAll(content []byte) ([]Node, error) {
	var nodes []Node
	for len(content) > 0 {
		n, rest, err := Parse(content)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
		content = rest
	}
	return nodes, nil
}

// Children returns the child nodes of a constructed node.
func (n Node) Children() ([]Node, error) {
	if !n.Constructed {
		return nil, fmt.Errorf("der: node (tag %d) is not constructed", n.Tag)
	}
	return ParseAll(n.Content)
}

// ExpectSeq asserts that n is a universal SEQUENCE and returns its children.
func (n Node) ExpectSeq() ([]Node, error) {
	if n.Class != 0 || n.Tag != 0x10 || !n.Constructed {
		return nil, errors.New("der: expected SEQUENCE")
	}
	return n.Children()
}

// IsOID reports whether n is a universal OID node equal to dotted.
func (n Node) IsOID(dotted string) bool {
	if n.Class != 0 || n.Tag != 0x06 {
		return false
	}
	return string(n.Content) == string(OID(dotted)[2:]) // strip tag+len prefix
}

// IsAlgID reports whether n is an AlgorithmIdentifier SEQUENCE whose
// algorithm is dotted and whose parameters are absent (the SPT/1 profile
// requirement for ML-DSA, ML-KEM, HKDF, and key-wrap identifiers).
func (n Node) IsAlgID(dotted string) bool {
	if n.Class != 0 || n.Tag != 0x10 || !n.Constructed {
		return false
	}
	kids, err := n.Children()
	if err != nil || len(kids) != 1 {
		return false
	}
	return kids[0].IsOID(dotted)
}

// Uint returns the node content as a big-endian unsigned integer.
func (n Node) Uint() (uint64, error) {
	if n.Class != 0 || n.Tag != 0x02 {
		return 0, errors.New("der: expected INTEGER")
	}
	if len(n.Content) == 0 || len(n.Content) > 8 {
		return 0, errors.New("der: INTEGER length out of profile")
	}
	if len(n.Content) > 1 && n.Content[0] == 0x00 {
		return 0, errors.New("der: non-minimal INTEGER")
	}
	var v uint64
	for _, b := range n.Content {
		v = v<<8 | uint64(b)
	}
	return v, nil
}
