// Package cidr analyses IPv4 and IPv6 CIDR blocks: their address ranges,
// sizes and overlaps.
package cidr

import (
	"fmt"
	"math/big"
	"net/netip"
)

// Block is a CIDR block with its host bits cleared, such as 10.0.0.0/8.
//
// The zero Block is invalid; use [Parse] to obtain a valid one. Blocks are
// comparable: two are equal (==) when they have the same first address and
// prefix length.
type Block struct {
	prefix netip.Prefix // always masked, or the zero Prefix
}

// ParseError reports a string that is not valid CIDR notation.
type ParseError struct {
	Input string // the string passed to Parse
	Err   error  // the underlying error from net/netip
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("parse CIDR %q: %v", e.Input, e.Err)
}

func (e *ParseError) Unwrap() error { return e.Err }

// Parse parses s in CIDR notation, such as "10.0.0.0/8" or "2001:db8::/32".
//
// Host bits are cleared, so "10.0.0.5/8" yields 10.0.0.0/8; the bool result
// reports whether s had any host bits set. On failure the error is a
// *[ParseError].
func Parse(s string) (Block, bool, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return Block{}, false, &ParseError{Input: s, Err: err}
	}
	masked := p.Masked()
	return Block{prefix: masked}, masked != p, nil
}

// IsValid reports whether b was produced by a successful [Parse].
func (b Block) IsValid() bool { return b.prefix.IsValid() }

// Prefix returns b as a masked [netip.Prefix].
func (b Block) Prefix() netip.Prefix { return b.prefix }

// String returns b in CIDR notation.
func (b Block) String() string { return b.prefix.String() }

// First returns the lowest address in b, or the zero Addr if b is invalid.
func (b Block) First() netip.Addr { return b.prefix.Addr() }

// Last returns the highest address in b, or the zero Addr if b is invalid.
func (b Block) Last() netip.Addr {
	if !b.IsValid() {
		return netip.Addr{}
	}
	addr := b.prefix.Addr()
	bytes := addr.As16()
	hostFrom := 128 - addr.BitLen() + b.prefix.Bits() // first host bit within the 128-bit form
	for bit := hostFrom; bit < 128; bit++ {
		bytes[bit/8] |= 1 << (7 - bit%8)
	}
	last := netip.AddrFrom16(bytes)
	if addr.Is4() {
		return last.Unmap()
	}
	return last
}

// Addresses returns the number of addresses in b, or 0 if b is invalid.
func (b Block) Addresses() *big.Int {
	if !b.IsValid() {
		return new(big.Int)
	}
	return new(big.Int).Lsh(big.NewInt(1), uint(b.prefix.Addr().BitLen()-b.prefix.Bits()))
}

// UsableHosts returns the number of assignable host addresses in b. For IPv4
// the network and broadcast addresses are excluded, except in /31 and /32
// blocks (RFC 3021). For IPv6 every address is counted. It returns 0 if b is
// invalid.
func (b Block) UsableHosts() *big.Int {
	n := b.Addresses()
	if b.prefix.Addr().Is4() && b.prefix.Bits() < 31 {
		n.Sub(n, big.NewInt(2))
	}
	return n
}
