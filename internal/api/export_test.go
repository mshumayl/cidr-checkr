package api

import (
	"log/slog"
	"net/http"
)

// RecoverPanics exposes recoverPanics to the black-box tests.
func RecoverPanics(logger *slog.Logger, next http.Handler) http.Handler {
	return recoverPanics(logger, next)
}
