package cidr

import (
	"cmp"
	"net/netip"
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
// duplicates first. [Nest] describes the same overlaps, and counts them
// exactly, in O(n log n) whatever k is.
func Overlaps(blocks []Block) []Overlap {
	order := addressOrder(blocks)

	// In this order, the blocks overlapping order[i] that come after it are
	// exactly those that start before order[i] ends. The first one that starts
	// later, or is in the other family, ends the scan.
	overlaps := []Overlap{}
	for i, outer := range order {
		last := blocks[outer].Last()
		for _, inner := range order[i+1:] {
			if !reaches(last, blocks[inner]) {
				break
			}
			overlaps = append(overlaps, Overlap{A: outer, B: inner})
		}
	}
	return overlaps
}

// Nesting is where a block sits among the blocks that contain it.
type Nesting struct {
	// Parent is the index of the smallest block containing this one, or -1
	// if there is none. Among identical blocks, each one's parent is the
	// previous one by index, matching the A < B rule of [Overlap].
	Parent int
	// Depth is the number of blocks containing this one: the length of its
	// chain of parents.
	Depth int
}

// Nest returns the [Nesting] of every block, in O(n log n) time and O(n)
// space however many overlaps there are. Invalid blocks get Parent -1 and
// Depth 0 and are nobody's parent.
//
// It describes every overlap exactly. The pairs [Overlaps] returns are
// precisely {A: ancestor, B: i} for each block i and each block on its chain
// of parents, so len(Overlaps(blocks)) equals the sum of all depths.
func Nest(blocks []Block) []Nesting {
	nest := make([]Nesting, len(blocks))
	for i := range nest {
		nest[i].Parent = -1
	}
	// Sweep in address order, keeping the chain of blocks that contain the
	// current position. Blocks are nested or disjoint, so a block that ends
	// before the next one starts contains nothing after it either.
	// Each chain entry keeps its block's last address, which costs a 16-byte
	// computation, so it is worked out once per block rather than per check.
	type link struct {
		index int
		last  netip.Addr
	}
	var chain []link
	for _, i := range addressOrder(blocks) {
		for len(chain) > 0 && !reaches(chain[len(chain)-1].last, blocks[i]) {
			chain = chain[:len(chain)-1]
		}
		if len(chain) > 0 {
			nest[i] = Nesting{Parent: chain[len(chain)-1].index, Depth: len(chain)}
		}
		chain = append(chain, link{index: i, last: blocks[i].Last()})
	}
	return nest
}

// addressOrder returns the indexes of the valid blocks sorted by family (IPv4
// first), first address, prefix length (broader first) and finally index.
func addressOrder(blocks []Block) []int {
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
	return order
}

// reaches reports whether a block ending at last overlaps b, given that b
// comes after it in address order.
func reaches(last netip.Addr, b Block) bool {
	first := b.First()
	return first.BitLen() == last.BitLen() && first.Compare(last) <= 0
}
