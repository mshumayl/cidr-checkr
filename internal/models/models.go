package models

import "math/big"

type CIDRRequest struct {
	CIDRs []string `json:"cidrs"`
}

// CIDROverlap describes the address range shared by two CIDRs.
// CIDR1 and CIDR2 echo the CIDRs exactly as they appeared in the request.
// OverlapHosts counts every address in the overlapping range (not only usable hosts);
// compare it with CIDRInfo.TotalAddresses.
type CIDROverlap struct {
	CIDR1        string   `json:"cidr1"`
	CIDR2        string   `json:"cidr2"`
	OverlapRange string   `json:"overlap_range"`
	OverlapHosts *big.Int `json:"overlap_hosts"`
}

// CIDRInfo describes a single CIDR.
// TotalHosts is the number of usable host addresses: for IPv4 the network and
// broadcast addresses are excluded except for /31 and /32 (RFC 3021); for IPv6
// every address is counted. TotalAddresses is the size of the block.
type CIDRInfo struct {
	CIDR           string   `json:"cidr"`
	FirstIP        string   `json:"first_ip"`
	LastIP         string   `json:"last_ip"`
	TotalHosts     *big.Int `json:"total_hosts"`
	TotalAddresses *big.Int `json:"total_addresses"`
}

type AnalysisResponse struct {
	CIDRDetails  []CIDRInfo    `json:"cidr_details"`
	Overlaps     []CIDROverlap `json:"overlaps"`
	HasCollision bool          `json:"has_collision"`
	Warnings     []string      `json:"warnings,omitempty"`
}
