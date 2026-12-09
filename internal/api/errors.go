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
	codeInvalidJSON      errorCode = "invalid_json"
	codeBodyTooLarge     errorCode = "body_too_large"
	codeTooFewCIDRs      errorCode = "too_few_cidrs"
	codeTooManyCIDRs     errorCode = "too_many_cidrs"
	codeInvalidCIDR      errorCode = "invalid_cidr"
	codeDuplicateCIDR    errorCode = "duplicate_cidr"
	codeTooManyOverlaps  errorCode = "too_many_overlaps"
	codeMethodNotAllowed errorCode = "method_not_allowed"
	codeInternal         errorCode = "internal_error"
)

func (c errorCode) status() int {
	switch c {
	case codeInvalidJSON, codeTooFewCIDRs, codeTooManyCIDRs, codeInvalidCIDR, codeDuplicateCIDR:
		return http.StatusBadRequest
	case codeTooManyOverlaps:
		return http.StatusUnprocessableEntity
	case codeMethodNotAllowed:
		return http.StatusMethodNotAllowed
	case codeBodyTooLarge:
		return http.StatusRequestEntityTooLarge
	case codeInternal:
		return http.StatusInternalServerError
	}
	return http.StatusInternalServerError
}

// requestError is a problem with the client's request, or codeInternal.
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
	case codeTooFewCIDRs, codeTooManyCIDRs, codeInvalidCIDR, codeDuplicateCIDR, codeTooManyOverlaps:
		return "invalid input: " + e.message
	case codeMethodNotAllowed:
		return "Method not allowed"
	case codeInternal:
		return "Internal server error"
	}
	return e.message
}

// asRequestError returns err as a *requestError. Any other error is logged and
// becomes codeInternal, so its details never reach the client.
func (s *Server) asRequestError(r *http.Request, err error) *requestError {
	if reqErr, ok := errors.AsType[*requestError](err); ok {
		return reqErr
	}
	s.logger.ErrorContext(r.Context(), "unexpected error", slog.Any("error", err))
	return &requestError{code: codeInternal, message: "internal server error"}
}

// writeLegacyError writes err as the legacy route's plain-text error.
func (s *Server) writeLegacyError(w http.ResponseWriter, r *http.Request, err error) {
	reqErr := s.asRequestError(r, err)
	http.Error(w, reqErr.legacyText(), reqErr.code.status())
}

// errorResponse is the v1 JSON error format.
type errorResponse struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code    errorCode `json:"code"`
	Message string    `json:"message"`
	Input   string    `json:"input,omitempty"`
}

// writeError writes err in the v1 JSON error format.
func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	reqErr := s.asRequestError(r, err)
	s.writeJSON(w, r, reqErr.code.status(), errorResponse{Error: errorBody{
		Code:    reqErr.code,
		Message: reqErr.message,
		Input:   reqErr.input,
	}})
}
