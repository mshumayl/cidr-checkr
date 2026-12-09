package cidr_test

import (
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/mshumayl/cidr-checkr/cidr"
)

func TestNest(t *testing.T) {
	t.Parallel()

	none := cidr.Nesting{Parent: -1}
	tests := []struct {
		name   string
		blocks []string
		want   []cidr.Nesting
	}{
		{name: "none", blocks: nil, want: []cidr.Nesting{}},
		{name: "disjoint", blocks: []string{"192.168.1.0/24", "10.0.0.0/8"}, want: []cidr.Nesting{none, none}},
		{
			name:   "chain listed out of order",
			blocks: []string{"10.1.2.0/24", "10.0.0.0/8", "10.1.0.0/16"},
			want:   []cidr.Nesting{{Parent: 2, Depth: 2}, none, {Parent: 1, Depth: 1}},
		},
		{
			name:   "same start, narrower listed first",
			blocks: []string{"10.0.0.0/24", "10.0.0.0/16", "10.0.0.0/8"},
			want:   []cidr.Nesting{{Parent: 1, Depth: 2}, {Parent: 2, Depth: 1}, none},
		},
		{
			name:   "siblings share a parent",
			blocks: []string{"10.0.0.0/8", "10.0.0.0/9", "10.128.0.0/9", "10.5.0.0/16"},
			want:   []cidr.Nesting{none, {Parent: 0, Depth: 1}, {Parent: 0, Depth: 1}, {Parent: 1, Depth: 2}},
		},
		{
			name:   "identical blocks chain by index",
			blocks: []string{"10.0.0.0/24", "10.0.0.0/24", "10.0.0.0/24"},
			want:   []cidr.Nesting{none, {Parent: 0, Depth: 1}, {Parent: 1, Depth: 2}},
		},
		{
			name:   "IPv4 and IPv6 never nest",
			blocks: []string{"::/0", "10.0.0.0/8", "0.0.0.0/0", "::ffff:10.0.0.0/104"},
			want:   []cidr.Nesting{none, {Parent: 2, Depth: 1}, none, {Parent: 0, Depth: 1}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := cidr.Nest(mustParseAll(t, tt.blocks))
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("Nest(%q) mismatch (-want +got):\n%s", tt.blocks, diff)
			}
		})
	}
}

func TestNestInvalidBlock(t *testing.T) {
	t.Parallel()

	blocks := []cidr.Block{{}, mustParse(t, "10.0.0.0/8"), mustParse(t, "10.1.0.0/16")}
	want := []cidr.Nesting{{Parent: -1}, {Parent: -1}, {Parent: 1, Depth: 1}}
	if diff := cmp.Diff(want, cidr.Nest(blocks)); diff != "" {
		t.Errorf("Nest mismatch (-want +got):\n%s", diff)
	}
}

func TestOverlaps(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		blocks []string
		want   []cidr.Overlap
	}{
		{name: "none", blocks: nil, want: []cidr.Overlap{}},
		{name: "single", blocks: []string{"10.0.0.0/8"}, want: []cidr.Overlap{}},
		{name: "disjoint", blocks: []string{"192.168.1.0/24", "10.0.0.0/8"}, want: []cidr.Overlap{}},
		{name: "adjacent", blocks: []string{"192.168.1.0/24", "192.168.2.0/24"}, want: []cidr.Overlap{}},
		{
			name:   "nested, broader listed second",
			blocks: []string{"10.1.0.0/16", "10.0.0.0/8"},
			want:   []cidr.Overlap{{A: 1, B: 0}},
		},
		{
			// Same first address: only the prefix-length tiebreak in the sort
			// puts the broader block first.
			name:   "same start, narrower listed first",
			blocks: []string{"10.0.0.0/16", "10.0.0.0/8"},
			want:   []cidr.Overlap{{A: 1, B: 0}},
		},
		{
			name:   "siblings inside a parent",
			blocks: []string{"10.0.0.0/8", "10.0.0.0/9", "10.128.0.0/9", "10.5.0.0/16"},
			want:   []cidr.Overlap{{A: 0, B: 1}, {A: 0, B: 3}, {A: 0, B: 2}, {A: 1, B: 3}},
		},
		{
			name:   "identical blocks keep index order",
			blocks: []string{"10.0.0.0/24", "10.0.0.0/24", "10.0.0.0/24"},
			want:   []cidr.Overlap{{A: 0, B: 1}, {A: 0, B: 2}, {A: 1, B: 2}},
		},
		{
			name:   "IPv4 and IPv6 never overlap",
			blocks: []string{"::/0", "10.0.0.0/8", "0.0.0.0/0", "2001:db8::/32"},
			want:   []cidr.Overlap{{A: 2, B: 1}, {A: 0, B: 3}},
		},
		{
			name:   "/31 contains /32",
			blocks: []string{"10.0.0.1/32", "10.0.0.0/31"},
			want:   []cidr.Overlap{{A: 1, B: 0}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := cidr.Overlaps(mustParseAll(t, tt.blocks))
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("Overlaps(%q) mismatch (-want +got):\n%s", tt.blocks, diff)
			}
		})
	}
}

func TestOverlapsSkipsInvalidBlocks(t *testing.T) {
	t.Parallel()

	blocks := []cidr.Block{{}, mustParse(t, "10.0.0.0/8"), {}, mustParse(t, "10.1.0.0/16")}
	want := []cidr.Overlap{{A: 1, B: 3}}
	if diff := cmp.Diff(want, cidr.Overlaps(blocks)); diff != "" {
		t.Errorf("mismatch (-want +got):\n%s", diff)
	}
}

// benchShapes returns the inputs for the overlap benchmarks, at several sizes.
//   - sparse: mostly disjoint /24s with a /16 every 256 blocks, so k ≈ n.
//   - deep: a 115-block nested IPv6 chain plus /128 leaves inside it, so every
//     leaf has 115 containers and k ≈ 115n. This is the overlap-heaviest
//     shape the HTTP API's default limits admit.
type benchShape struct {
	name  string
	sizes []int
	cidr  func(i int) string
}

func benchShapes() []benchShape {
	return []benchShape{
		{"sparse", []int{1_000, 10_000, 100_000}, func(i int) string {
			if i%256 == 0 {
				return fmt.Sprintf("10.%d.0.0/16", (i/256)%256)
			}
			return fmt.Sprintf("10.%d.%d.0/24", (i/256)%256, i%256)
		}},
		{"deep", []int{1_000, 10_000}, func(i int) string {
			const chain = 115
			if i < chain {
				return fmt.Sprintf("::/%d", i)
			}
			return fmt.Sprintf("::%x/128", i-chain)
		}},
	}
}

func benchBlocks(b *testing.B, n int, cidrAt func(int) string) []cidr.Block {
	b.Helper()
	blocks := make([]cidr.Block, n)
	for i := range blocks {
		blk, _, err := cidr.Parse(cidrAt(i))
		if err != nil {
			b.Fatal(err)
		}
		blocks[i] = blk
	}
	return blocks
}

// BenchmarkOverlaps lists every overlapping pair: O(n log n + k).
func BenchmarkOverlaps(b *testing.B) {
	for _, shape := range benchShapes() {
		for _, n := range shape.sizes {
			b.Run(fmt.Sprintf("%s/%d", shape.name, n), func(b *testing.B) {
				blocks := benchBlocks(b, n, shape.cidr)
				for b.Loop() {
					cidr.Overlaps(blocks)
				}
			})
		}
	}
}

// BenchmarkNest describes the same overlaps, and counts them, in O(n log n)
// however large k is.
func BenchmarkNest(b *testing.B) {
	for _, shape := range benchShapes() {
		for _, n := range shape.sizes {
			b.Run(fmt.Sprintf("%s/%d", shape.name, n), func(b *testing.B) {
				blocks := benchBlocks(b, n, shape.cidr)
				for b.Loop() {
					cidr.Nest(blocks)
				}
			})
		}
	}
}
