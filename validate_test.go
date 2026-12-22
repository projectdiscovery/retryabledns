package retryabledns

import (
	"net"
	"testing"

	"github.com/miekg/dns"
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

func TestInternalRangeCheckerIPv6Boundaries(t *testing.T) {
	rc, err := newInternalRangeChecker()
	require.NoError(t, err)

	testCases := []struct {
		addr     string
		internal bool
	}{
		{"::", true},
		{"::1", true},
		{"::2", false},
		{"::7f00:1", false},
		{"64:ff9b::1", true},
		{"64:ff9b:1::1", true},
		{"64:ff9b:1:ffff:ffff:ffff:ffff:ffff", true},
		{"64:ff9b:2::1", false},
		{"2606:4700:4700::1111", false},
	}
	for _, tc := range testCases {
		ip := net.ParseIP(tc.addr)
		require.NotNil(t, ip, tc.addr)
		require.Equal(t, tc.internal, rc.ContainsIPv6(ip), "ContainsIPv6(%q)", tc.addr)
	}
}

func TestInternalRangeCheckerIPv4MappedIPv6(t *testing.T) {
	rc, err := newInternalRangeChecker()
	require.NoError(t, err)

	internal := []string{
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
		"::ffff:192.168.1.1",
	}
	for _, addr := range internal {
		ip := net.ParseIP(addr)
		require.NotNil(t, ip)
		require.NotNil(t, ip.To4())
		require.True(t, rc.ContainsIPv6(ip), "expected ContainsIPv6(%q) to be true", addr)
	}
	require.False(t, rc.ContainsIPv6(net.ParseIP("::ffff:8.8.8.8")))
}

func TestParseFromRRIPv4MappedAAAA(t *testing.T) {
	prev := CheckInternalIPs
	CheckInternalIPs = true
	defer func() { CheckInternalIPs = prev }()

	msg := &dns.Msg{
		Answer: []dns.RR{
			&dns.AAAA{
				Hdr:  dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.ParseIP("::ffff:127.0.0.1"),
			},
		},
	}
	d := &DNSData{}
	require.NoError(t, d.ParseFromMsg(msg))
	require.True(t, d.HasInternalIPs)
	require.Equal(t, []string{"127.0.0.1"}, d.InternalIPs)
}
