package service

import (
	"cmp"
	"errors"
	"fmt"
	"github.com/mshumayl/cidr-checkr/internal/models"
	"math/big"
	"net/netip"
	"slices"
)

// MaxCIDRs caps the number of CIDRs accepted in a single analysis.
const MaxCIDRs = 10000

// ErrInvalidInput is wrapped by every error caused by bad caller input.
var ErrInvalidInput = errors.New("invalid input")

type Analyzer struct{}

func NewAnalyzer() *Analyzer {
	return &Analyzer{}
}

type parsedCIDR struct {
	input  string
	prefix netip.Prefix // masked (host bits cleared)
}

func (a *Analyzer) Analyze(cidrs []string) (*models.AnalysisResponse, error) {
	if len(cidrs) < 2 {
		return nil, fmt.Errorf("%w: at least two CIDRs are required", ErrInvalidInput)
	}
	if len(cidrs) > MaxCIDRs {
		return nil, fmt.Errorf("%w: at most %d CIDRs are allowed, got %d", ErrInvalidInput, MaxCIDRs, len(cidrs))
	}

	response := &models.AnalysisResponse{
		CIDRDetails: make([]models.CIDRInfo, len(cidrs)),
		Overlaps:    []models.CIDROverlap{},
	}

	parsed := make([]parsedCIDR, len(cidrs))
	for i, cidr := range cidrs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("%w: failed to parse CIDR %q: %v", ErrInvalidInput, cidr, err)
		}
		masked := p.Masked()
		if masked != p {
			response.Warnings = append(response.Warnings,
				fmt.Sprintf("CIDR %q has host bits set; treated as %s", cidr, masked))
		}
		parsed[i] = parsedCIDR{input: cidr, prefix: masked}
		response.CIDRDetails[i] = cidrInfo(cidr, masked)
	}

	// Sort by address family (IPv4 first), then start address, then broader
	// prefixes first. Stable so equal prefixes keep request order.
	slices.SortStableFunc(parsed, func(x, y parsedCIDR) int {
		return cmp.Or(
			x.prefix.Addr().Compare(y.prefix.Addr()),
			cmp.Compare(x.prefix.Bits(), y.prefix.Bits()),
		)
	})

	// Prefixes either nest or are disjoint. With the list sorted, once a later
	// prefix starts after the current one ends (or is in another family), no
	// further prefix can overlap the current one, so the scan stops early. Total
	// work is O(n log n + k) for k overlaps.
	for i := range parsed {
		end := lastAddr(parsed[i].prefix)
		for j := i + 1; j < len(parsed); j++ {
			next := parsed[j].prefix.Addr()
			if next.BitLen() != end.BitLen() || next.Compare(end) > 0 {
				break
			}
			response.Overlaps = append(response.Overlaps, overlap(parsed[i], parsed[j]))
			response.HasCollision = true
		}
	}

	return response, nil
}

func cidrInfo(input string, p netip.Prefix) models.CIDRInfo {
	total := addressCount(p)
	hosts := new(big.Int).Set(total)
	if p.Addr().Is4() && p.Bits() < 31 {
		hosts.Sub(hosts, big.NewInt(2)) // exclude network and broadcast addresses
	}
	return models.CIDRInfo{
		CIDR:           input,
		FirstIP:        p.Addr().String(),
		LastIP:         lastAddr(p).String(),
		TotalHosts:     hosts,
		TotalAddresses: total,
	}
}

// overlap assumes a and b overlap and a sorts before b, so b is nested in a.
func overlap(a, b parsedCIDR) models.CIDROverlap {
	inner := b.prefix
	if a.prefix.Bits() > inner.Bits() {
		inner = a.prefix
	}
	return models.CIDROverlap{
		CIDR1:        a.input,
		CIDR2:        b.input,
		OverlapRange: fmt.Sprintf("%s - %s", inner.Addr(), lastAddr(inner)),
		OverlapHosts: addressCount(inner),
	}
}

// addressCount returns 2^(address bits - prefix bits).
func addressCount(p netip.Prefix) *big.Int {
	return new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits()))
}

// lastAddr returns the highest address in the masked prefix p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As16()
	offset := 0
	if p.Addr().Is4() {
		offset = 96
	}
	for bit := offset + p.Bits(); bit < 128; bit++ {
		b[bit/8] |= 1 << (7 - bit%8)
	}
	a := netip.AddrFrom16(b)
	if p.Addr().Is4() {
		return a.Unmap()
	}
	return a
}
