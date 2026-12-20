package nmt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/celestiaorg/nmt/namespace"
)

// The tests in this file pin the exact roots and proofs of the tree. Root
// computation uses only crypto/sha256 and code in this repository, but
// celestia-app and celestia-node use these roots in block headers and in
// proofs that clients verify. A change to any value here breaks consensus.
//
// The expected values were computed once with this package at commit ffc8bdf
// (Go 1.26). Do not update them to make a change pass.

const goldenNamespaceSize = 29

// goldenLeaves returns count leaves. Each leaf is a 29-byte namespace and a
// 483-byte payload, like a Celestia share. The namespaces are 1, 1, 3, 3, 5,
// 5, and so on: they are sorted, namespace proofs cover more than one leaf,
// and the even namespaces are absent. When
// parityTail is true, the last half of the leaves use the max namespace, like
// the parity shares of an extended data square row.
func goldenLeaves(count int, parityTail bool) [][]byte {
	leaves := make([][]byte, count)
	for i := range leaves {
		leaf := make([]byte, goldenNamespaceSize+483)
		ns := leaf[:goldenNamespaceSize]
		if parityTail && i >= count/2 {
			for j := range ns {
				ns[j] = 0xff
			}
		} else {
			ns[goldenNamespaceSize-1] = byte(2*(i/2) + 1)
		}
		for j := goldenNamespaceSize; j < len(leaf); j++ {
			leaf[j] = byte(i*13 + j*3)
		}
		leaves[i] = leaf
	}
	return leaves
}

func goldenTree(t *testing.T, leaves [][]byte, ignoreMaxNs bool) *NamespacedMerkleTree {
	t.Helper()
	tree := New(sha256.New(), NamespaceIDSize(goldenNamespaceSize), IgnoreMaxNamespace(ignoreMaxNs))
	for _, leaf := range leaves {
		require.NoError(t, tree.Push(leaf))
	}
	return tree
}

func goldenNamespace(b byte) namespace.ID {
	ns := make([]byte, goldenNamespaceSize)
	ns[goldenNamespaceSize-1] = b
	return ns
}

func hashNodes(nodes [][]byte) string {
	return hex.EncodeToString(bytes.Join(nodes, nil))
}

func TestGoldenRoots(t *testing.T) {
	testCases := []struct {
		leaves      int
		parityTail  bool
		ignoreMaxNs bool
		want        string
	}{
		{1, false, true, "00000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000001b006c2ece2d2fdcdcc511f944f7d3ce98e1398214e0eba918ea315d192de9c20"},
		{2, false, true, "00000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000001e1ccad8f5460eb1a36301a3d3594f51e7f6e85e6ac1b328b5a2b0a49565248fe"},
		{3, false, true, "0000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000343801a24ee9209de2d0c59e560aabb428b7ffffdedfac0a5df1254fb94cbfedd"},
		{4, false, true, "0000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000387a1ef766e8f951636f22c5cf041e3db3a705c5c1701e4eb844d1fdd312e85d7"},
		{7, false, true, "00000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000007387e478d9421be1774d3733b74072056e1bcddc90642accb8be2e22557a8b850"},
		{8, false, true, "00000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000007ed127ce814f96e91b8a7e6f69b08fa8f0560a19062a3b1a6e93c76746e09f474"},
		{8, true, true, "00000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000003585202308c4d97c0ed13a9ad74178244fb3ceab7fe4cc20f4685658dc003da71"},
		{8, true, false, "0000000000000000000000000000000000000000000000000000000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff585202308c4d97c0ed13a9ad74178244fb3ceab7fe4cc20f4685658dc003da71"},
		{16, true, true, "0000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000775f7e01b1cc0d997ba5c6bc8d33264a5875d84dfdebcdac5ffc6eb8598726433"},
	}
	for _, tc := range testCases {
		name := fmt.Sprintf("%d leaves/parityTail=%t/ignoreMaxNs=%t", tc.leaves, tc.parityTail, tc.ignoreMaxNs)
		t.Run(name, func(t *testing.T) {
			tree := goldenTree(t, goldenLeaves(tc.leaves, tc.parityTail), tc.ignoreMaxNs)
			root, err := tree.Root()
			require.NoError(t, err)
			assert.Equal(t, tc.want, hex.EncodeToString(root))
		})
	}
}

func TestGoldenEmptyRoot(t *testing.T) {
	tree := goldenTree(t, nil, true)
	root, err := tree.Root()
	require.NoError(t, err)
	assert.Equal(t, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hex.EncodeToString(root))
}

// TestGoldenProofs pins the nodes of inclusion, range and absence proofs, and
// checks that each proof verifies against the pinned root.
func TestGoldenProofs(t *testing.T) {
	leaves := goldenLeaves(8, true)
	tree := goldenTree(t, leaves, true)
	root, err := tree.Root()
	require.NoError(t, err)

	t.Run("namespace proof", func(t *testing.T) {
		nID := goldenNamespace(3)
		proof, err := tree.ProveNamespace(nID)
		require.NoError(t, err)
		assert.Equal(t, 2, proof.Start())
		assert.Equal(t, 4, proof.End())
		assert.Equal(t, "00000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000001e1ccad8f5460eb1a36301a3d3594f51e7f6e85e6ac1b328b5a2b0a49565248feffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3add73a39547fe260add59c11f333df602e14ab0587f118308cc5f134f454725", hashNodes(proof.Nodes()))
		assert.True(t, proof.VerifyNamespace(sha256.New(), nID, leaves[2:4], root))
	})
	t.Run("absence proof", func(t *testing.T) {
		nID := goldenNamespace(2)
		proof, err := tree.ProveNamespace(nID)
		require.NoError(t, err)
		assert.True(t, proof.IsOfAbsence())
		assert.Equal(t, 2, proof.Start())
		assert.Equal(t, 3, proof.End())
		assert.Equal(t, "00000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000003e7c2d6026131a0c33ffb6a8d1a05c5b0cc476ea102da6037d15050b191e835f8", hex.EncodeToString(proof.LeafHash()))
		assert.Equal(t, "00000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000001e1ccad8f5460eb1a36301a3d3594f51e7f6e85e6ac1b328b5a2b0a49565248fe00000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000003f4362d5ec8fcd9a57de84ed5ed47719577be1ec2e70cc7754f0bc542231b94e1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3add73a39547fe260add59c11f333df602e14ab0587f118308cc5f134f454725", hashNodes(proof.Nodes()))
		assert.True(t, proof.VerifyNamespace(sha256.New(), nID, nil, root))
	})
	t.Run("range proof", func(t *testing.T) {
		proof, err := tree.ProveRange(2, 4)
		require.NoError(t, err)
		assert.Equal(t, "00000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000001e1ccad8f5460eb1a36301a3d3594f51e7f6e85e6ac1b328b5a2b0a49565248feffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3add73a39547fe260add59c11f333df602e14ab0587f118308cc5f134f454725", hashNodes(proof.Nodes()))
		payloads := [][]byte{leaves[2][goldenNamespaceSize:], leaves[3][goldenNamespaceSize:]}
		assert.True(t, proof.VerifyInclusion(sha256.New(), goldenNamespace(3), payloads, root))
	})
	t.Run("inclusion proof of a parity leaf", func(t *testing.T) {
		proof, err := tree.Prove(5)
		require.NoError(t, err)
		assert.Equal(t, "0000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000387a1ef766e8f951636f22c5cf041e3db3a705c5c1701e4eb844d1fdd312e85d7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9901acce8c1148c79c12ab04484a1073e28cb980711ae4f075064c58ef586cffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa5ec12589133784fb807b2149d3423c0b6d50c7ffe68ce33e4c7971a72fc8275", hashNodes(proof.Nodes()))
		maxNs := namespace.ID(leaves[5][:goldenNamespaceSize])
		assert.True(t, proof.VerifyInclusion(sha256.New(), maxNs, [][]byte{leaves[5][goldenNamespaceSize:]}, root))
	})
}
