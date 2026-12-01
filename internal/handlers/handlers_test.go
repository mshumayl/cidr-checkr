package handlers

import (
	"bytes"
	"encoding/json"
	"github.com/mshumayl/cidr-checkr/internal/models"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnalyzeCIDRs(t *testing.T) {
	body, _ := json.Marshal(models.CIDRRequest{CIDRs: []string{"192.168.1.0/24", "10.0.0.0/8"}})
	req := httptest.NewRequest(http.MethodPost, "/api/analyze-cidrs", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	AnalyzeCIDRs(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %v, want 200", resp.Status)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}

	var got models.AnalysisResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := []struct {
		cidr, first, last string
		hosts, addresses  int64
	}{
		{"192.168.1.0/24", "192.168.1.0", "192.168.1.255", 254, 256},
		{"10.0.0.0/8", "10.0.0.0", "10.255.255.255", 16777214, 16777216},
	}
	if len(got.CIDRDetails) != len(want) {
		t.Fatalf("got %d details, want %d", len(got.CIDRDetails), len(want))
	}
	for i, w := range want {
		d := got.CIDRDetails[i]
		if d.CIDR != w.cidr || d.FirstIP != w.first || d.LastIP != w.last ||
			d.TotalHosts.Int64() != w.hosts || d.TotalAddresses.Int64() != w.addresses {
			t.Errorf("details[%d] = %+v, want %+v", i, d, w)
		}
	}
	if got.HasCollision || len(got.Overlaps) != 0 {
		t.Errorf("unexpected overlaps: %+v", got.Overlaps)
	}
}

func TestAnalyzeCIDRsIPv6CountIsExactJSONNumber(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/analyze-cidrs",
		strings.NewReader(`{"cidrs":["2001:db8::/32","2001:db8::/48"]}`))
	w := httptest.NewRecorder()
	AnalyzeCIDRs(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"overlap_hosts":1208925819614629174706176`) {
		t.Errorf("body missing exact IPv6 overlap count: %s", w.Body)
	}
}

func TestAnalyzeCIDRsErrors(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		body       string
		wantStatus int
		wantBody   string
	}{
		{"wrong method", http.MethodGet, "", http.StatusMethodNotAllowed, "Method not allowed"},
		{"malformed JSON", http.MethodPost, `{"cidrs":`, http.StatusBadRequest, "Invalid request payload"},
		{"too few CIDRs", http.MethodPost, `{"cidrs":["10.0.0.0/8"]}`, http.StatusBadRequest, "at least two CIDRs"},
		{"unparseable CIDR", http.MethodPost, `{"cidrs":["bad","10.0.0.0/8"]}`, http.StatusBadRequest, `"bad"`},
		{"body too large", http.MethodPost, `{"cidrs":["` + strings.Repeat("a", maxBodyBytes) + `"]}`, http.StatusRequestEntityTooLarge, "too large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/api/analyze-cidrs", strings.NewReader(tt.body))
			w := httptest.NewRecorder()
			AnalyzeCIDRs(w, req)
			if w.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", w.Code, tt.wantStatus)
			}
			if !strings.Contains(w.Body.String(), tt.wantBody) {
				t.Errorf("body = %q, want it to contain %q", w.Body, tt.wantBody)
			}
			if strings.Contains(w.Body.String(), "%v") {
				t.Errorf("body contains unformatted verb: %q", w.Body)
			}
		})
	}
}
