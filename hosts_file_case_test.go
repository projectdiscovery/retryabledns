package retryabledns

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Host names are case-insensitive and may end in a dot, in the hosts file as
// well as in a query.
func TestHostsFileNameIsCaseInsensitive(t *testing.T) {
	fr := newFakeResolverFunc(t, rrByQtype(nil))
	client, err := NewWithOptions(Options{
		BaseResolvers: []string{fr.Addr()},
		MaxRetries:    1,
		Timeout:       500 * time.Millisecond,
		Hostsfile:     true,
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "hosts")
	require.NoError(t, os.WriteFile(path, []byte("10.0.0.5 Intranet.Local\n10.0.0.6 intranet.local\n10.0.0.7 other.local.\n"), 0o600))
	client.knownHosts, err = loadKnownHosts(path)
	require.NoError(t, err)

	for _, tt := range []struct {
		host string
		want []string
	}{
		{"Intranet.Local", []string{"10.0.0.5", "10.0.0.6"}},
		{"intranet.local", []string{"10.0.0.5", "10.0.0.6"}},
		{"INTRANET.LOCAL.", []string{"10.0.0.5", "10.0.0.6"}},
		{"Other.local", []string{"10.0.0.7"}},
	} {
		data, err := client.A(tt.host)
		require.NoError(t, err)
		require.Equal(t, tt.want, data.A, tt.host)
		require.True(t, data.HostsFile, tt.host)
	}

	data, err := client.A("missing.local")
	require.NoError(t, err)
	require.Empty(t, data.A)
	require.False(t, data.HostsFile)
}
