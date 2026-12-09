package cidr_test

import (
	"maps"
	"net/netip"
	"testing"

	"github.com/mshumayl/cidr-checkr/cidr"
)

// FuzzOverlaps checks [cidr.Overlaps] and [cidr.Nest] against a brute-force
// O(n²) oracle on arbitrary mixes of IPv4 and IPv6 blocks, and checks every
// reported pair's containment contract.
func FuzzOverlaps(f *testing.F) {
	f.Add([]byte{10, 0, 0, 0, 8, 10, 0, 0, 0, 9, 10, 128, 0, 0, 9})
	f.Add([]byte{10, 0, 0, 1, 32, 10, 0, 0, 0, 31, 0, 0, 0, 0, 0})
	f.Add([]byte{0x20, 0x01, 0, 0, 0x80 | 32, 0x20, 0x01, 0, 0, 0x80 | 48, 10, 0, 0, 0, 8})
	f.Add([]byte{1, 2, 3, 4, 24, 1, 2, 3, 4, 24, 1, 2, 3, 4, 24})

	f.Fuzz(func(t *testing.T, data []byte) {
		blocks := blocksFromBytes(t, data)
		got := cidr.Overlaps(blocks)

		want := bruteForceOverlaps(blocks)
		if len(got) != len(want) {
			t.Fatalf("Overlaps returned %d pairs, brute force found %d; blocks %v", len(got), len(want), blocks)
		}
		seen := map[cidr.Overlap]bool{}
		for _, o := range got {
			if seen[o] {
				t.Fatalf("duplicate pair %+v", o)
			}
			seen[o] = true
			if !want[o] {
				t.Fatalf("unexpected pair %+v (%v, %v)", o, blocks[o.A], blocks[o.B])
			}
			if !contains(blocks[o.A].Prefix(), blocks[o.B].Prefix()) {
				t.Fatalf("pair %+v: %v does not contain %v", o, blocks[o.A], blocks[o.B])
			}
		}

		checkNest(t, blocks, want)
	})
}

// checkNest checks that [cidr.Nest] describes exactly the overlaps in want:
// each block paired with every block on its chain of parents, with Depth equal
// to the chain's length.
func checkNest(t *testing.T, blocks []cidr.Block, want map[cidr.Overlap]bool) {
	t.Helper()
	fromNest := map[cidr.Overlap]bool{}
	nest := cidr.Nest(blocks)
	for i, n := range nest {
		depth := 0
		for p := n.Parent; p != -1; p = nest[p].Parent {
			fromNest[cidr.Overlap{A: p, B: i}] = true
			depth++
		}
		if depth != n.Depth {
			t.Fatalf("block %d (%v): Depth %d, but its parent chain has %d blocks", i, blocks[i], n.Depth, depth)
		}
	}
	if !maps.Equal(fromNest, want) {
		t.Fatalf("Nest describes %d overlaps, brute force found %d; blocks %v", len(fromNest), len(want), blocks)
	}
}

// blocksFromBytes turns every 5 bytes into a block. The first 4 bytes are an
// address; the last byte's low 7 bits are the prefix length and its high bit
// selects IPv6 (the 4 bytes then become the top of 2001:db8::/32-style space).
// Short prefixes and repeated bytes make overlaps common.
func blocksFromBytes(t *testing.T, data []byte) []cidr.Block {
	t.Helper()
	const maxBlocks = 64
	var blocks []cidr.Block
	for i := 0; i+5 <= len(data) && len(blocks) < maxBlocks; i += 5 {
		var addr netip.Addr
		bits := int(data[i+4] & 0x7f)
		if data[i+4]&0x80 != 0 {
			var b16 [16]byte
			copy(b16[:4], data[i:i+4])
			addr = netip.AddrFrom16(b16)
			bits %= 129
		} else {
			addr = netip.AddrFrom4([4]byte(data[i : i+4]))
			bits %= 33
		}
		b, _, err := cidr.Parse(netip.PrefixFrom(addr, bits).String())
		if err != nil {
			t.Fatalf("generated an unparseable block: %v", err)
		}
		blocks = append(blocks, b)
	}
	return blocks
}
