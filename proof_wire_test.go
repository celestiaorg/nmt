package nmt_test

import (
	"encoding/hex"
	"testing"

	"github.com/celestiaorg/nmt"
	"github.com/celestiaorg/nmt/pb"
	gogoproto "github.com/gogo/protobuf/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests in this file pin the wire format of pb.Proof, which is generated
// with github.com/gogo/protobuf. Other projects store and send proofs in this
// format, so a dependency update must not change it. The expected bytes come
// from the protobuf encoding rules in pb/proof.proto, not from the library.

var proofWireTestCases = []struct {
	name  string
	proof pb.Proof
	// wire is the hex of the protobuf encoding.
	wire string
}{
	{
		name:  "empty proof",
		proof: pb.Proof{},
		wire:  "",
	},
	{
		name: "inclusion proof",
		proof: pb.Proof{
			Start: 1,
			End:   3,
			Nodes: [][]byte{{0xaa}, {0xbb, 0xbc}},
		},
		// 08 01: start = 1
		// 10 03: end = 3
		// 1a 01 aa: nodes[0]
		// 1a 02 bbbc: nodes[1]
		wire: "0801" + "1003" + "1a01aa" + "1a02bbbc",
	},
	{
		name: "absence proof with max namespace ignored",
		proof: pb.Proof{
			Start:                 300,
			End:                   301,
			Nodes:                 [][]byte{{0x01}},
			LeafHash:              []byte{0xcc, 0xdd},
			IsMaxNamespaceIgnored: true,
		},
		// 08 ac02: start = 300 (varint)
		// 10 ad02: end = 301 (varint)
		// 1a 01 01: nodes[0]
		// 22 02 ccdd: leaf_hash
		// 28 01: is_max_namespace_ignored = true
		wire: "08ac02" + "10ad02" + "1a0101" + "2202ccdd" + "2801",
	},
	{
		name:  "negative start",
		proof: pb.Proof{Start: -1},
		// int64 -1 is a 10 byte varint.
		wire: "08ffffffffffffffffff01",
	},
}

func TestProofProtoGoldenWireFormat(t *testing.T) {
	for _, tc := range proofWireTestCases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := hex.DecodeString(tc.wire)
			require.NoError(t, err)

			got, err := tc.proof.Marshal()
			require.NoError(t, err)
			assert.Equal(t, tc.wire, hex.EncodeToString(got), "Marshal")
			assert.Equal(t, len(want), tc.proof.Size(), "Size")

			got, err = gogoproto.Marshal(&tc.proof)
			require.NoError(t, err)
			assert.Equal(t, tc.wire, hex.EncodeToString(got), "gogoproto.Marshal")

			var decoded pb.Proof
			require.NoError(t, decoded.Unmarshal(want))
			assertProofProtoEqual(t, tc.proof, decoded)

			var gogoDecoded pb.Proof
			require.NoError(t, gogoproto.Unmarshal(want, &gogoDecoded))
			assertProofProtoEqual(t, tc.proof, gogoDecoded)
		})
	}
}

func assertProofProtoEqual(t *testing.T, want, got pb.Proof) {
	t.Helper()
	assert.Equal(t, want, got)
}

// TestProofProtoUnmarshalSkipsUnknownFields checks that a decoder ignores a
// field that pb/proof.proto does not define, as protobuf requires for forward
// compatibility.
func TestProofProtoUnmarshalSkipsUnknownFields(t *testing.T) {
	// 08 02: start = 2
	// 30 07: unknown field 6 (varint) = 7
	// 10 04: end = 4
	wire, err := hex.DecodeString("0802" + "3007" + "1004")
	require.NoError(t, err)

	var decoded pb.Proof
	require.NoError(t, decoded.Unmarshal(wire))
	assert.Equal(t, int64(2), decoded.Start)
	assert.Equal(t, int64(4), decoded.End)
}

func TestProofProtoUnmarshalRejectsMalformedInput(t *testing.T) {
	testCases := []struct {
		name string
		wire string
	}{
		{"truncated varint", "08ff"},
		{"length past end of input", "1a05aa"},
		{"wrong wire type for start", "0901"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.wire)
			require.NoError(t, err)
			var decoded pb.Proof
			assert.Error(t, decoded.Unmarshal(wire))
		})
	}
}

// TestProofJSONGolden pins the JSON format of nmt.Proof. MarshalJSON encodes
// the gogo/protobuf generated pb.Proof with encoding/json, so the JSON field
// names come from the struct tags in pb/proof.pb.go.
func TestProofJSONGolden(t *testing.T) {
	proof := nmt.NewAbsenceProof(1, 2, [][]byte{{0x01, 0x02}}, []byte{0x03}, true)
	const want = `{"start":1,"end":2,"nodes":["AQI="],"leaf_hash":"Aw==","is_max_namespace_ignored":true}`

	got, err := proof.MarshalJSON()
	require.NoError(t, err)
	assert.JSONEq(t, want, string(got))

	var decoded nmt.Proof
	require.NoError(t, decoded.UnmarshalJSON([]byte(want)))
	assert.Equal(t, proof, decoded)
}

func TestProtoToProofGolden(t *testing.T) {
	wire, err := hex.DecodeString("08ac02" + "10ad02" + "1a0101" + "2202ccdd" + "2801")
	require.NoError(t, err)
	var protoProof pb.Proof
	require.NoError(t, protoProof.Unmarshal(wire))

	got := nmt.ProtoToProof(protoProof)
	want := nmt.NewAbsenceProof(300, 301, [][]byte{{0x01}}, []byte{0xcc, 0xdd}, true)
	assert.Equal(t, want, got)
}
