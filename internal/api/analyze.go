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
	var req analyzeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return analyzeResponse{}, &requestError{code: codeBodyTooLarge, message: "request body too large"}
		}
		return analyzeResponse{}, &requestError{code: codeInvalidJSON, message: "invalid JSON: " + err.Error()}
	}
	if len(req.CIDRs) < minCIDRs {
		return analyzeResponse{}, &requestError{
			code:    codeTooFewCIDRs,
			message: "at least two CIDRs are required", // pinned by the legacy snapshots; keep in step with minCIDRs
		}
	}
	if len(req.CIDRs) > s.cfg.MaxCIDRs {
		return analyzeResponse{}, &requestError{
			code:    codeTooManyCIDRs,
			message: fmt.Sprintf("at most %d CIDRs are allowed, got %d", s.cfg.MaxCIDRs, len(req.CIDRs)),
		}
	}

	resp := analyzeResponse{
		CIDRDetails: make([]cidrDetail, len(req.CIDRs)),
	}
	blocks := make([]cidr.Block, len(req.CIDRs))
	for i, in := range req.CIDRs {
		b, hostBits, err := cidr.Parse(in)
		if err != nil {
			var perr *cidr.ParseError
			if !errors.As(err, &perr) {
				return analyzeResponse{}, fmt.Errorf("parse %q: %w", in, err)
			}
			return analyzeResponse{}, &requestError{
				code:    codeInvalidCIDR,
				message: fmt.Sprintf("failed to parse CIDR %q: %v", perr.Input, perr.Err),
				input:   in,
			}
		}
		if hostBits {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("CIDR %q has host bits set; treated as %s", in, b))
		}
		blocks[i] = b
		resp.CIDRDetails[i] = cidrDetail{
			CIDR:           in,
			FirstIP:        b.First().String(),
			LastIP:         b.Last().String(),
			TotalHosts:     b.UsableHosts(),
			TotalAddresses: b.Addresses(),
		}
	}

	pairs := cidr.Overlaps(blocks)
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
