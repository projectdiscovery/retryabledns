package retryabledns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestTraceSetsHost(t *testing.T) {
	fr := newFakeResolver(t, dns.RcodeSuccess, arecord(fakeHost, "203.0.113.10"))

	original := RootDNSServersIPv4
	RootDNSServersIPv4 = []string{fr.addr}
	defer func() { RootDNSServersIPv4 = original }()

	client, err := New([]string{fr.addr}, 1)
	require.NoError(t, err)

	trace, err := client.Trace(fakeHost, dns.TypeA, 2)
	require.NoError(t, err)
	require.Equal(t, fakeHost, trace.Host)
}
