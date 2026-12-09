package cidr_test

import (
	"errors"
	"math/big"
	"net/netip"
	"testing"

	"github.com/mshumayl/cidr-checkr/cidr"
)

func TestParse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in       string
		want     string
		hostBits bool
	}{
		{in: "10.0.0.0/8", want: "10.0.0.0/8"},
		{in: "10.0.0.5/8", want: "10.0.0.0/8", hostBits: true},
		{in: "2001:db8::/32", want: "2001:db8::/32"},
		{in: "2001:db8::1/64", want: "2001:db8::/64", hostBits: true},
		{in: "::ffff:10.0.0.0/104", want: "::ffff:10.0.0.0/104"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			b, hostBits, err := cidr.Parse(tt.in)
			if err != nil {
				t.Fatalf("Parse(%q): %v", tt.in, err)
			}
			if !b.IsValid() || b.String() != tt.want || hostBits != tt.hostBits {
				t.Errorf("Parse(%q) = %v, %v, want %s, %v", tt.in, b, hostBits, tt.want, tt.hostBits)
			}
		})
	}
}

func TestParseError(t *testing.T) {
	t.Parallel()

	for _, in := range []string{"", "bad", "10.0.0.0", "10.0.0.0/33", "2001:db8::/129", "10.0.0.0/-1"} {
		t.Run(in, func(t *testing.T) {
			t.Parallel()
			b, _, err := cidr.Parse(in)
			perr, ok := errors.AsType[*cidr.ParseError](err)
			if !ok {
				t.Fatalf("Parse(%q) error = %v, want *ParseError", in, err)
			}
			if perr.Input != in || perr.Unwrap() == nil {
				t.Errorf("ParseError = %+v, want Input %q and a wrapped error", perr, in)
			}
			if b.IsValid() {
				t.Errorf("Parse(%q) returned a valid block on error", in)
			}
		})
	}
}

func TestBlockRangeAndSize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in, first, last  string
		hosts, addresses string
	}{
		{"192.168.1.0/24", "192.168.1.0", "192.168.1.255", "254", "256"},
		{"10.0.0.0/8", "10.0.0.0", "10.255.255.255", "16777214", "16777216"},
		{"10.0.0.0/30", "10.0.0.0", "10.0.0.3", "2", "4"},
		{"10.0.0.0/31", "10.0.0.0", "10.0.0.1", "2", "2"},
		{"10.0.0.1/32", "10.0.0.1", "10.0.0.1", "1", "1"},
		{"0.0.0.0/0", "0.0.0.0", "255.255.255.255", "4294967294", "4294967296"},
		{"2001:db8::/32", "2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "79228162514264337593543950336", "79228162514264337593543950336"},
		{"2001:db8::/64", "2001:db8::", "2001:db8::ffff:ffff:ffff:ffff", "18446744073709551616", "18446744073709551616"},
		{"2001:db8::1/128", "2001:db8::1", "2001:db8::1", "1", "1"},
		{"::/0", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "340282366920938463463374607431768211456", "340282366920938463463374607431768211456"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			b := mustParse(t, tt.in)
			if b.First().String() != tt.first || b.Last().String() != tt.last {
				t.Errorf("range = %s - %s, want %s - %s", b.First(), b.Last(), tt.first, tt.last)
			}
			if got := b.UsableHosts(); got.Cmp(bigInt(t, tt.hosts)) != 0 {
				t.Errorf("UsableHosts() = %s, want %s", got, tt.hosts)
			}
			if got := b.Addresses(); got.Cmp(bigInt(t, tt.addresses)) != 0 {
				t.Errorf("Addresses() = %s, want %s", got, tt.addresses)
			}
		})
	}
}

func TestZeroBlock(t *testing.T) {
	t.Parallel()

	var b cidr.Block
	if b.IsValid() || b.First().IsValid() || b.Last().IsValid() || b.Prefix().IsValid() {
		t.Errorf("zero Block reports valid parts: %+v", b)
	}
	if b.Addresses().Sign() != 0 || b.UsableHosts().Sign() != 0 {
		t.Errorf("zero Block sizes = %s, %s, want 0, 0", b.Addresses(), b.UsableHosts())
	}
}

func TestSizesAreNotShared(t *testing.T) {
	t.Parallel()

	b := mustParse(t, "10.0.0.0/24")
	b.Addresses().SetInt64(0)
	b.UsableHosts().SetInt64(0)
	if b.Addresses().Int64() != 256 || b.UsableHosts().Int64() != 254 {
		t.Error("mutating a returned size changed later results")
	}
}

func mustParse(t *testing.T, s string) cidr.Block {
	t.Helper()
	b, _, err := cidr.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bigInt(t *testing.T, s string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		t.Fatalf("bad integer literal %q", s)
	}
	return n
}

func mustParseAll(t *testing.T, ss []string) []cidr.Block {
	t.Helper()
	blocks := make([]cidr.Block, len(ss))
	for i, s := range ss {
		blocks[i] = mustParse(t, s)
	}
	return blocks
}

// bruteForceOverlaps is the O(n²) oracle for [cidr.Overlaps]: every pair (i, j)
// of valid blocks that overlap, oriented so the first contains the second.
func bruteForceOverlaps(blocks []cidr.Block) map[cidr.Overlap]bool {
	got := map[cidr.Overlap]bool{}
	for i := range blocks {
		for j := i + 1; j < len(blocks); j++ {
			pi, pj := blocks[i].Prefix(), blocks[j].Prefix()
			if !pi.IsValid() || !pj.IsValid() || !pi.Overlaps(pj) {
				continue
			}
			// Overlapping blocks are nested; equal lengths mean identical blocks.
			if pj.Bits() < pi.Bits() {
				got[cidr.Overlap{A: j, B: i}] = true
			} else {
				got[cidr.Overlap{A: i, B: j}] = true
			}
		}
	}
	return got
}

// contains reports whether outer contains every address of inner.
func contains(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}
