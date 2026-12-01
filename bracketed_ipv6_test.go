package retryabledns

import "testing"

func TestParseResolverBracketedIPv6WithoutPort(t *testing.T) {
	tests := map[string]string{
		"[2001:4860:4860::8888]":     "[2001:4860:4860::8888]:53",
		"tcp:[::1]":                  "[::1]:53",
		"dot:[2606:4700:4700::1111]": "[2606:4700:4700::1111]:853",
		"[::1]:5353":                 "[::1]:5353",
		"2001:4860:4860::8888":       "[2001:4860:4860::8888]:53",
	}
	for input, want := range tests {
		if got := parseResolver(input).String(); got != want {
			t.Errorf("parseResolver(%q) = %q, want %q", input, got, want)
		}
	}
}
