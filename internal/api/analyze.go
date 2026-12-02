package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"

	"github.com/mshumayl/cidr-checkr/cidr"
)

type analyzeRequest struct {
	CIDRs []string `json:"cidrs"`
}

// analyzeResponse is the wire format of a successful analysis. Field names and
// order are part of the API and pinned by the snapshot tests.
type analyzeResponse struct {
	CIDRDetails  []cidrDetail `json:"cidr_details"`
	Overlaps     []overlap    `json:"overlaps"`
	HasCollision bool         `json:"has_collision"`
	Warnings     []string     `json:"warnings,omitempty"`
}

type cidrDetail struct {
	CIDR           string   `json:"cidr"`
	FirstIP        string   `json:"first_ip"`
	LastIP         string   `json:"last_ip"`
	TotalHosts     *big.Int `json:"total_hosts"`
	TotalAddresses *big.Int `json:"total_addresses"`
}

type overlap struct {
	CIDR1        string   `json:"cidr1"`
	CIDR2        string   `json:"cidr2"`
	OverlapRange string   `json:"overlap_range"`
	OverlapHosts *big.Int `json:"overlap_hosts"`
}

// analyze decodes and analyses an analyze request. Client errors are returned
// as *requestError.
func (s *Server) analyze(r *http.Request) (analyzeResponse, error) {
	req, err := s.decodeRequest(r)
	if err != nil {
		return analyzeResponse{}, err
	}
	blocks, warnings, err := parseBlocks(req.CIDRs)
	if err != nil {
		return analyzeResponse{}, err
	}

	// Check the cap before building any of the response.
	pairs := cidr.Overlaps(blocks)
	if len(pairs) > s.cfg.MaxOverlaps {
		return analyzeResponse{}, &requestError{
			code:    codeTooManyOverlaps,
			message: fmt.Sprintf("the CIDRs overlap in %d pairs, more than the %d one response may report", len(pairs), s.cfg.MaxOverlaps),
		}
	}

	resp := analyzeResponse{
		CIDRDetails: make([]cidrDetail, len(blocks)),
		Warnings:    warnings,
	}
	for i, b := range blocks {
		resp.CIDRDetails[i] = cidrDetail{
			CIDR:           req.CIDRs[i],
			FirstIP:        b.First().String(),
			LastIP:         b.Last().String(),
			TotalHosts:     b.UsableHosts(),
			TotalAddresses: b.Addresses(),
		}
	}

	resp.Overlaps = make([]overlap, len(pairs))
	for i, p := range pairs {
		shared := blocks[p.B] // blocks[p.A] contains blocks[p.B]
		resp.Overlaps[i] = overlap{
			CIDR1:        req.CIDRs[p.A],
			CIDR2:        req.CIDRs[p.B],
			OverlapRange: fmt.Sprintf("%s - %s", shared.First(), shared.Last()),
			OverlapHosts: shared.Addresses(),
		}
	}
	resp.HasCollision = len(pairs) > 0
	return resp, nil
}

// decodeRequest reads the request body and checks the number of CIDRs.
func (s *Server) decodeRequest(r *http.Request) (analyzeRequest, error) {
	var req analyzeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return analyzeRequest{}, &requestError{code: codeBodyTooLarge, message: "request body too large"}
		}
		return analyzeRequest{}, &requestError{code: codeInvalidJSON, message: "invalid JSON: " + err.Error()}
	}
	if len(req.CIDRs) < minCIDRs {
		return analyzeRequest{}, &requestError{
			code:    codeTooFewCIDRs,
			message: "at least two CIDRs are required", // pinned by the legacy snapshots; keep in step with minCIDRs
		}
	}
	if len(req.CIDRs) > s.cfg.MaxCIDRs {
		return analyzeRequest{}, &requestError{
			code:    codeTooManyCIDRs,
			message: fmt.Sprintf("at most %d CIDRs are allowed, got %d", s.cfg.MaxCIDRs, len(req.CIDRs)),
		}
	}
	return req, nil
}

// parseBlocks parses every input and returns warnings for inputs with host
// bits set. The first unparseable or duplicate input is a *requestError.
//
// Duplicate blocks are rejected because n copies of one block would produce
// n(n-1)/2 overlaps. Without duplicates, overlapping blocks are strictly
// nested, so each block is contained by at most 128 others and there are at
// most 128n overlaps. That is still too many to report at large n, so
// [Config.MaxOverlaps] caps the total.
func parseBlocks(inputs []string) ([]cidr.Block, []string, error) {
	blocks := make([]cidr.Block, len(inputs))
	var warnings []string
	firstIndex := make(map[cidr.Block]int, len(inputs))
	for i, in := range inputs {
		b, hostBits, err := cidr.Parse(in)
		if err != nil {
			return nil, nil, invalidCIDRError(in, err)
		}
		if j, dup := firstIndex[b]; dup {
			return nil, nil, &requestError{
				code:    codeDuplicateCIDR,
				message: fmt.Sprintf("CIDR %q at index %d is the same block as %q at index %d (%s)", in, i, inputs[j], j, b),
				input:   in,
			}
		}
		firstIndex[b] = i
		if hostBits {
			warnings = append(warnings, fmt.Sprintf("CIDR %q has host bits set; treated as %s", in, b))
		}
		blocks[i] = b
	}
	return blocks, warnings, nil
}

func invalidCIDRError(in string, err error) error {
	var perr *cidr.ParseError
	if !errors.As(err, &perr) {
		return fmt.Errorf("parse %q: %w", in, err)
	}
	return &requestError{
		code:    codeInvalidCIDR,
		message: fmt.Sprintf("failed to parse CIDR %q: %v", perr.Input, perr.Err),
		input:   in,
	}
}

// handleAnalyze serves POST /api/v1/analyze.
func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	resp, err := s.analyze(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	s.writeJSON(w, r, http.StatusOK, resp)
}

// handleAnalyzeMethodNotAllowed answers any other method on /api/v1/analyze in
// the JSON error format.
func (s *Server) handleAnalyzeMethodNotAllowed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Allow", http.MethodPost)
	s.writeError(w, r, &requestError{code: codeMethodNotAllowed, message: "method " + r.Method + " not allowed; use POST"})
}

// handleLegacyAnalyze serves /api/analyze-cidrs, which keeps its original
// plain-text errors.
func (s *Server) handleLegacyAnalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeLegacyError(w, r, &requestError{code: codeMethodNotAllowed, message: "method not allowed"})
		return
	}
	resp, err := s.analyze(r)
	if err != nil {
		s.writeLegacyError(w, r, err)
		return
	}
	s.writeJSON(w, r, http.StatusOK, resp)
}

// writeJSON encodes v before writing any header, so an encoding failure can
// still become a 500 response.
func (s *Server) writeJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		s.logger.ErrorContext(r.Context(), "encode response", slog.Any("error", err))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(buf.Bytes()); err != nil {
		s.logger.WarnContext(r.Context(), "write response", slog.Any("error", err))
	}
}
