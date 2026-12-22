package retryabledns

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInternalRangeCheckerIPv6UnspecifiedAndRFC8215(t *testing.T) {
	rc, err := newInternalRangeChecker()
	require.NoError(t, err)

	for _, addr := range []string{
		"::",
		"0000:0000:0000:0000:0000:0000:0000:0000",
		"64:ff9b:1::1",
	} {
		ip := net.ParseIP(addr)
		require.NotNil(t, ip)
		require.True(t, rc.ContainsIPv6(ip), "expected ContainsIPv6(%q) to be true", addr)
	}
	require.False(t, rc.ContainsIPv6(net.ParseIP("2606:4700:4700::1111")))
}
