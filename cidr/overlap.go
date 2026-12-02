package cidr

import (
	"cmp"
	"slices"
)

// Overlap is a pair of blocks that share at least one address. A and B are
// indexes into the slice passed to [Overlaps].
//
// CIDR blocks are either nested or disjoint, so blocks[A] always contains
// blocks[B] and the shared range is exactly blocks[B]. When the two blocks are
// identical, A < B.
type Overlap struct {
	A, B int
}

// Overlaps reports every pair of blocks that share at least one address.
// IPv4 and IPv6 blocks never overlap each other, and invalid blocks never
// overlap anything.
//
// Pairs are ordered by the position of blocks[A] and then blocks[B] in address
// order, where blocks sort by family (IPv4 first), first address, prefix length
// (broader first) and finally index.
//
// It runs in O(n log n + k) time for n blocks and k overlaps. Without
// repeated blocks, overlapping blocks are strictly nested, so k ≤ 128n. With
// repeats, k can reach n²/2; callers handling untrusted input should reject
// duplicates first.
func Overlaps(blocks []Block) []Overlap {
	order := make([]int, 0, len(blocks))
	for i, b := range blocks {
		if b.IsValid() {
			order = append(order, i)
		}
	}
	slices.SortStableFunc(order, func(i, j int) int {
		return cmp.Or(
			blocks[i].First().Compare(blocks[j].First()),
			cmp.Compare(blocks[i].prefix.Bits(), blocks[j].prefix.Bits()),
		)
	})

	// In this order, the blocks overlapping order[i] that come after it are
	// exactly those that start before order[i] ends. The first one that starts
	// later, or is in the other family, ends the scan.
	overlaps := []Overlap{}
	for i, outer := range order {
		last := blocks[outer].Last()
		for _, inner := range order[i+1:] {
			first := blocks[inner].First()
			if first.BitLen() != last.BitLen() || first.Compare(last) > 0 {
				break
			}
			overlaps = append(overlaps, Overlap{A: outer, B: inner})
		}
	}
	return overlaps
}
