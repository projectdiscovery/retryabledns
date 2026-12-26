package retryabledns

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// RootDNSServersIPv4, which Trace starts from, lists the IPv4 address of every
// server in RootDNSServers.
func TestRootDNSServersIPv4MatchesRootDNSServers(t *testing.T) {
	var want []string
	for _, server := range RootDNSServers {
		want = append(want, net.JoinHostPort(server.IPv4, "53"))
	}
	require.Equal(t, want, RootDNSServersIPv4)
}

// b.root-servers.net was renumbered on 2023-11-27, see
// https://b.root-servers.org/news/2023/05/16/new-addresses.html
func TestBRootAddress(t *testing.T) {
	for _, server := range RootDNSServers {
		if server.Host == "b.root-servers.net" {
			require.Equal(t, "170.247.170.2", server.IPv4)
			require.Equal(t, "2801:1b8:10::b", server.IPv6)
			return
		}
	}
	t.Fatal("b.root-servers.net is not in RootDNSServers")
}
