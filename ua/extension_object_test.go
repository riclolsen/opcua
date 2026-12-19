// Copyright 2018-2020 opcua authors. All rights reserved.
// Use of this source code is governed by a MIT-style license that can be
// found in the LICENSE file.

package ua

import (
	"io"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtensionObject(t *testing.T) {
	cases := []CodecTestCase{
		{
			Name:   "anonymous-user-identity-token",
			Struct: NewExtensionObject(&AnonymousIdentityToken{PolicyID: "anonymous"}),
			Bytes: []byte{
				// TypeID
				0x01, 0x00, 0x41, 0x01,
				// EncodingMask
				0x01,
				// Length
				0x0d, 0x00, 0x00, 0x00,
				// AnonymousIdentityToken
				0x09, 0x00, 0x00, 0x00, 0x61, 0x6e, 0x6f, 0x6e, 0x79, 0x6d, 0x6f, 0x75, 0x73,
			},
		},
	}
	RunCodecTest(t, cases)
}

// OPC 10000-6 §5.2.2.15, Table 25: "The length shall be specified if the body is encoded" - a negative length cannot be satisfied (see ReadN).
func TestExtensionObjectDecodeRejectsNegativeInt32BodyLength(t *testing.T) {
	for _, n := range []uint32{0x80000000} {
		d := []byte{
			// TypeID
			0x00, 0x00,
			// EncodingMask: ExtensionObjectBinary
			0x01,
			// Length
			byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24),
		}
		var e ExtensionObject
		_, err := e.Decode(d)
		require.Equal(t, io.ErrUnexpectedEOF, err)
	}
}

func TestExtensionObjectUnknownType(t *testing.T) {
	// ns=2;i=1234 is not registered, so the body cannot be decoded.
	typeID := NewFourByteExpandedNodeID(2, 1234)
	body := []byte{0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	bytes := []byte{
		// TypeID
		0x01, 0x02, 0xd2, 0x04,
		// EncodingMask
		0x01,
		// Length
		0x08, 0x00, 0x00, 0x00,
		// Body
		0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	RunCodecTest(t, []CodecTestCase{
		{
			Name: "unknown-type-keeps-body",
			Struct: &ExtensionObject{
				EncodingMask: ExtensionObjectBinary,
				TypeID:       typeID,
				body:         string(body),
			},
			Bytes: bytes,
		},
	})

	t.Run("body does not alias the input", func(t *testing.T) {
		b := slices.Clone(bytes)
		var e ExtensionObject
		_, err := e.Decode(b)
		require.NoError(t, err)
		require.Nil(t, e.Value)
		require.Equal(t, body, e.Body())

		b[9] = 0xff
		require.Equal(t, body, e.Body())

		e.Body()[0] = 0xff
		require.Equal(t, body, e.Body())
	})

	t.Run("decoded value has no body", func(t *testing.T) {
		e := &ExtensionObject{body: string(body)}
		b, err := NewExtensionObject(&AnonymousIdentityToken{PolicyID: "anonymous"}).Encode()
		require.NoError(t, err)
		_, err = e.Decode(b)
		require.NoError(t, err)
		require.IsType(t, &AnonymousIdentityToken{}, e.Value)
		require.Nil(t, e.Body())
	})

	t.Run("empty object has no body", func(t *testing.T) {
		var e ExtensionObject
		_, err := e.Decode([]byte{0x00, 0x00, 0x00})
		require.NoError(t, err)
		require.Nil(t, e.Value)
		require.Nil(t, e.Body())
	})
}

// OPC 10000-6 §5.2.2.15: an XML body is the UTF-8 XmlElement and the Length
// is its only length prefix. The OPC Foundation .NET stack sends these, for
// example in the Variant arrays of its reference Sample Server.
func TestExtensionObjectXML(t *testing.T) {
	xml := XMLElement("<a>b</a>")
	RunCodecTest(t, []CodecTestCase{
		{
			Name: "xml-body",
			Struct: &ExtensionObject{
				EncodingMask: ExtensionObjectXML,
				TypeID:       NewFourByteExpandedNodeID(2, 5000),
				Value:        &xml,
			},
			Bytes: []byte{
				// TypeID
				0x01, 0x02, 0x88, 0x13,
				// EncodingMask
				0x02,
				// Length
				0x08, 0x00, 0x00, 0x00,
				// Body: the XML itself, no second length prefix
				0x3c, 0x61, 0x3e, 0x62, 0x3c, 0x2f, 0x61, 0x3e,
			},
		},
	})

	// The decoder must consume exactly the body, so what follows the
	// extension object in a Variant array still decodes.
	t.Run("in a variant array", func(t *testing.T) {
		b := []byte{
			// Variant: array of Variant, 2 elements
			0x98, 0x02, 0x00, 0x00, 0x00,
			// element 0: ExtensionObject with an XML body
			0x16, 0x01, 0x02, 0x88, 0x13, 0x02, 0x08, 0x00, 0x00, 0x00,
			0x3c, 0x61, 0x3e, 0x62, 0x3c, 0x2f, 0x61, 0x3e,
			// element 1: Int32 7
			0x06, 0x07, 0x00, 0x00, 0x00,
		}
		v := new(Variant)
		n, err := v.Decode(b)
		require.NoError(t, err)
		require.Equal(t, len(b), n)
		vs, ok := v.Value().([]*Variant)
		require.True(t, ok, "%T", v.Value())
		require.Len(t, vs, 2)
		eo, ok := vs[0].Value().(*ExtensionObject)
		require.True(t, ok, "%T", vs[0].Value())
		require.Equal(t, &xml, eo.Value)
		require.Equal(t, int32(7), vs[1].Value())

		out, err := v.Encode()
		require.NoError(t, err)
		require.Equal(t, b, out)
	})
}
