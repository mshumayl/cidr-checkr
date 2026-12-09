package cidr_test

import (
	"maps"
	"net/netip"
	"testing"

	"github.com/mshumayl/cidr-checkr/cidr"
)

// FuzzOverlaps checks [cidr.Overlaps] and [cidr.Nest] against a brute-force
// O(n²) oracle on arbitrary mixes of IPv4, IPv6, IPv4-mapped IPv6 and invalid
// blocks, and checks every reported pair's containment contract.
func FuzzOverlaps(f *testing.F) {
	const (
		v4, v6, mapped, invalid = 0, 1, 2, 3
	)
	f.Add([]byte{10, 0, 0, 0, v4, 8, 10, 0, 0, 0, v4, 9, 10, 128, 0, 0, v4, 9})
	f.Add([]byte{10, 0, 0, 1, v4, 32, 10, 0, 0, 0, v4, 31, 0, 0, 0, 0, v4, 0})
	f.Add([]byte{0x20, 0x01, 0, 0, v6, 32, 0x20, 0x01, 0, 0, v6, 48, 0x20, 0x01, 0, 0, v6, 128})
	f.Add([]byte{1, 2, 3, 4, v4, 24, 1, 2, 3, 4, v4, 24, 1, 2, 3, 4, v4, 24})
	f.Add([]byte{10, 0, 0, 0, v4, 8, 10, 0, 0, 0, mapped, 104, 0, 0, 0, 0, v6, 0, 0, 0, 0, 0, invalid, 0, 10, 1, 0, 0, mapped, 112})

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

// blocksFromBytes turns every 6 bytes into a block: 4 address bytes, a kind
// byte and a prefix-length byte. The kind (mod 4) selects
//   - IPv4 a.b.c.d/len%33,
//   - IPv6 with the 4 bytes at the top of the address, /len%129,
//   - IPv4-mapped IPv6 ::ffff:a.b.c.d, /len%129, which must never overlap
//     IPv4, or
//   - the zero (invalid) Block, which must never overlap anything.
//
// Short prefixes and repeated bytes make overlaps common.
func blocksFromBytes(t *testing.T, data []byte) []cidr.Block {
	t.Helper()
	const (
		size      = 6
		maxBlocks = 64
	)
	var blocks []cidr.Block
	for i := 0; i+size <= len(data) && len(blocks) < maxBlocks; i += size {
		v4 := [4]byte(data[i : i+4])
		bits := int(data[i+5])
		var prefix netip.Prefix
		switch data[i+4] % 4 {
		case 0:
			prefix = netip.PrefixFrom(netip.AddrFrom4(v4), bits%33)
		case 1:
			var b16 [16]byte
			copy(b16[:4], v4[:])
			prefix = netip.PrefixFrom(netip.AddrFrom16(b16), bits%129)
		case 2:
			prefix = netip.PrefixFrom(netip.AddrFrom16(netip.AddrFrom4(v4).As16()), bits%129)
		default:
			blocks = append(blocks, cidr.Block{})
			continue
		}
		b, _, err := cidr.Parse(prefix.String())
		if err != nil {
			t.Fatalf("generated an unparseable block: %v", err)
		}
		blocks = append(blocks, b)
	}
	return blocks
}
