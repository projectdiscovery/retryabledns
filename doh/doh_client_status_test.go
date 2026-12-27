package doh

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestDoHClientNon2xxReturnsStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer srv.Close()

	c := NewWithOptions(Options{
		DefaultResolver: Resolver{Name: "err", URL: srv.URL},
		HttpClient:      srv.Client(),
	})
	_, err := c.QueryWithJsonAPI(c.DefaultResolver, "example.com", A)
	require.ErrorContains(t, err, "429")

	_, err = c.QueryWithDOH(MethodGet, c.DefaultResolver, "example.com", dns.TypeA)
	require.ErrorContains(t, err, "429")

	_, err = c.QueryWithDOH(MethodPost, c.DefaultResolver, "example.com", dns.TypeA)
	require.ErrorContains(t, err, "429")
}
