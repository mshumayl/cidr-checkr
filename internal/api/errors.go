package api

import (
	"errors"
	"log/slog"
	"net/http"
)

// errorCode identifies a client error. The exhaustive linter checks that
// every switch over it handles every code.
type errorCode string

const (
	codeInvalidJSON  errorCode = "invalid_json"
	codeBodyTooLarge errorCode = "body_too_large"
	codeTooFewCIDRs  errorCode = "too_few_cidrs"
	codeTooManyCIDRs errorCode = "too_many_cidrs"
	codeInvalidCIDR  errorCode = "invalid_cidr"
)

func (c errorCode) status() int {
	switch c {
	case codeBodyTooLarge:
		return http.StatusRequestEntityTooLarge
	case codeInvalidJSON, codeTooFewCIDRs, codeTooManyCIDRs, codeInvalidCIDR:
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

// requestError is a problem with the client's request.
type requestError struct {
	code    errorCode
	message string
	input   string // the offending CIDR, if any
}

func (e *requestError) Error() string { return e.message }

// legacyText is the plain-text body the legacy route returns for e.
func (e *requestError) legacyText() string {
	switch e.code {
	case codeInvalidJSON:
		return "Invalid request payload"
	case codeBodyTooLarge:
		return "Request body too large"
	case codeTooFewCIDRs, codeTooManyCIDRs, codeInvalidCIDR:
		return "invalid input: " + e.message
	}
	return e.message
}

func (s *Server) writeLegacyError(w http.ResponseWriter, r *http.Request, err error) {
	var reqErr *requestError
	if !errors.As(err, &reqErr) {
		s.logger.ErrorContext(r.Context(), "analyze", slog.Any("error", err))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	http.Error(w, reqErr.legacyText(), reqErr.code.status())
}
