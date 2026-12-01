package service

import (
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"testing"
)

func bi(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("bad big int " + s)
	}
	return n
}

func TestCIDRInfo(t *testing.T) {
	tests := []struct {
		cidr      string
		first     string
		last      string
		hosts     string
		addresses string
	}{
		{"192.168.1.0/24", "192.168.1.0", "192.168.1.255", "254", "256"},
		{"10.0.0.0/8", "10.0.0.0", "10.255.255.255", "16777214", "16777216"},
		{"10.0.0.0/31", "10.0.0.0", "10.0.0.1", "2", "2"},
		{"10.0.0.1/32", "10.0.0.1", "10.0.0.1", "1", "1"},
		{"0.0.0.0/0", "0.0.0.0", "255.255.255.255", "4294967294", "4294967296"},
		{"2001:db8::/32", "2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "79228162514264337593543950336", "79228162514264337593543950336"},
		{"2001:db8::/64", "2001:db8::", "2001:db8::ffff:ffff:ffff:ffff", "18446744073709551616", "18446744073709551616"},
		{"2001:db8::1/128", "2001:db8::1", "2001:db8::1", "1", "1"},
		{"::/0", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "340282366920938463463374607431768211456", "340282366920938463463374607431768211456"},
	}
	for _, tt := range tests {
		t.Run(tt.cidr, func(t *testing.T) {
			info := cidrInfo(tt.cidr, netip.MustParsePrefix(tt.cidr).Masked())
			if info.FirstIP != tt.first || info.LastIP != tt.last {
				t.Errorf("range = %s - %s, want %s - %s", info.FirstIP, info.LastIP, tt.first, tt.last)
			}
			if info.TotalHosts.Cmp(bi(tt.hosts)) != 0 {
				t.Errorf("TotalHosts = %s, want %s", info.TotalHosts, tt.hosts)
			}
			if info.TotalAddresses.Cmp(bi(tt.addresses)) != 0 {
				t.Errorf("TotalAddresses = %s, want %s", info.TotalAddresses, tt.addresses)
			}
		})
	}
}

type wantOverlap struct {
	cidr1, cidr2, rng, hosts string
}

func TestAnalyzeOverlaps(t *testing.T) {
	tests := []struct {
		name  string
		cidrs []string
		want  []wantOverlap
	}{
		{
			name:  "disjoint IPv4",
			cidrs: []string{"192.168.1.0/24", "10.0.0.0/8"},
		},
		{
			name:  "adjacent IPv4",
			cidrs: []string{"192.168.1.0/24", "192.168.2.0/24"},
		},
		{
			name:  "nested IPv4",
			cidrs: []string{"10.0.0.0/8", "10.0.0.0/9", "10.128.0.0/9"},
			want: []wantOverlap{
				{"10.0.0.0/8", "10.0.0.0/9", "10.0.0.0 - 10.127.255.255", "8388608"},
				{"10.0.0.0/8", "10.128.0.0/9", "10.128.0.0 - 10.255.255.255", "8388608"},
			},
		},
		{
			name:  "narrow prefix listed first",
			cidrs: []string{"10.1.0.0/16", "10.0.0.0/8"},
			want: []wantOverlap{
				{"10.0.0.0/8", "10.1.0.0/16", "10.1.0.0 - 10.1.255.255", "65536"},
			},
		},
		{
			name:  "/31 and /32",
			cidrs: []string{"10.0.0.1/32", "10.0.0.0/31"},
			want: []wantOverlap{
				{"10.0.0.0/31", "10.0.0.1/32", "10.0.0.1 - 10.0.0.1", "1"},
			},
		},
		{
			name:  "IPv6 nested",
			cidrs: []string{"2001:db8::/32", "2001:db8::/48"},
			want: []wantOverlap{
				{"2001:db8::/32", "2001:db8::/48", "2001:db8:: - 2001:db8:0:ffff:ffff:ffff:ffff:ffff", "1208925819614629174706176"},
			},
		},
		{
			name:  "IPv4 and IPv6 never overlap",
			cidrs: []string{"::/0", "10.0.0.0/8", "0.0.0.0/0"},
			want: []wantOverlap{
				{"0.0.0.0/0", "10.0.0.0/8", "10.0.0.0 - 10.255.255.255", "16777216"},
			},
		},
		{
			name:  "host bits set keeps the original label",
			cidrs: []string{"10.0.0.5/8", "10.1.0.0/16"},
			want: []wantOverlap{
				{"10.0.0.5/8", "10.1.0.0/16", "10.1.0.0 - 10.1.255.255", "65536"},
			},
		},
		{
			name:  "duplicates",
			cidrs: []string{"10.0.0.0/24", "10.0.0.0/24"},
			want: []wantOverlap{
				{"10.0.0.0/24", "10.0.0.0/24", "10.0.0.0 - 10.0.0.255", "256"},
			},
		},
		{
			name:  "overlap after a disjoint sibling",
			cidrs: []string{"10.0.0.0/8", "10.0.0.0/16", "10.5.0.0/16"},
			want: []wantOverlap{
				{"10.0.0.0/8", "10.0.0.0/16", "10.0.0.0 - 10.0.255.255", "65536"},
				{"10.0.0.0/8", "10.5.0.0/16", "10.5.0.0 - 10.5.255.255", "65536"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := NewAnalyzer().Analyze(tt.cidrs)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if len(resp.CIDRDetails) != len(tt.cidrs) {
				t.Errorf("got %d details, want %d", len(resp.CIDRDetails), len(tt.cidrs))
			}
			for i, d := range resp.CIDRDetails {
				if d.CIDR != tt.cidrs[i] {
					t.Errorf("details[%d].CIDR = %q, want %q", i, d.CIDR, tt.cidrs[i])
				}
			}
			if resp.HasCollision != (len(tt.want) > 0) {
				t.Errorf("HasCollision = %v, want %v", resp.HasCollision, len(tt.want) > 0)
			}
			if len(resp.Overlaps) != len(tt.want) {
				t.Fatalf("got %d overlaps %+v, want %d", len(resp.Overlaps), resp.Overlaps, len(tt.want))
			}
			for i, o := range resp.Overlaps {
				w := tt.want[i]
				if o.CIDR1 != w.cidr1 || o.CIDR2 != w.cidr2 || o.OverlapRange != w.rng || o.OverlapHosts.Cmp(bi(w.hosts)) != 0 {
					t.Errorf("overlap[%d] = {%s %s %s %s}, want %+v", i, o.CIDR1, o.CIDR2, o.OverlapRange, o.OverlapHosts, w)
				}
			}
		})
	}
}

func TestAnalyzeWarnsOnHostBits(t *testing.T) {
	resp, err := NewAnalyzer().Analyze([]string{"10.0.0.5/8", "192.168.0.0/16"})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "10.0.0.5/8") {
		t.Errorf("Warnings = %q, want one warning mentioning 10.0.0.5/8", resp.Warnings)
	}
}

func TestAnalyzeInvalidInput(t *testing.T) {
	tooMany := make([]string, MaxCIDRs+1)
	for i := range tooMany {
		tooMany[i] = "10.0.0.0/32"
	}
	tests := []struct {
		name  string
		cidrs []string
	}{
		{"empty", nil},
		{"single", []string{"10.0.0.0/8"}},
		{"unparseable", []string{"bro why are you sending a string", "10.0.0.0/8"}},
		{"bad prefix length", []string{"10.0.0.0/33", "10.0.0.0/8"}},
		{"too many", tooMany},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewAnalyzer().Analyze(tt.cidrs)
			if !errors.Is(err, ErrInvalidInput) {
				t.Errorf("err = %v, want ErrInvalidInput", err)
			}
		})
	}
}

// TestAnalyzeMatchesBruteForce checks the early-exit scan against an O(n^2) oracle.
func TestAnalyzeMatchesBruteForce(t *testing.T) {
	var cidrs []string
	for i := 0; i < 40; i++ {
		cidrs = append(cidrs, fmt.Sprintf("10.%d.0.0/%d", (i*37)%8, 13+i%12))
	}
	resp, err := NewAnalyzer().Analyze(cidrs)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	want := 0
	for i := range cidrs {
		for j := i + 1; j < len(cidrs); j++ {
			if netip.MustParsePrefix(cidrs[i]).Masked().Overlaps(netip.MustParsePrefix(cidrs[j]).Masked()) {
				want++
			}
		}
	}
	if want == 0 {
		t.Fatal("test input produced no overlaps; oracle comparison is vacuous")
	}
	if len(resp.Overlaps) != want {
		t.Errorf("got %d overlaps, brute force found %d", len(resp.Overlaps), want)
	}
}
