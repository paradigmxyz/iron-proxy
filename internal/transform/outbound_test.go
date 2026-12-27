package transform

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSetOutboundDialer_InstallsAndRestores(t *testing.T) {
	original := http.DefaultClient.Transport
	t.Cleanup(func() {
		SetOutboundDialer(nil)
		require.Equal(t, original, http.DefaultClient.Transport)
	})

	called := false
	SetOutboundDialer(func(context.Context, string, string) (net.Conn, error) {
		called = true
		server, client := net.Pipe()
		require.NoError(t, server.Close())
		return client, nil
	})

	require.NotNil(t, OutboundDialer())
	require.NotNil(t, http.DefaultClient.Transport)

	conn, err := NewOutboundTransport().DialContext(context.Background(), "tcp", "example.com:443")
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.True(t, called)

	SetOutboundDialer(nil)
	require.Nil(t, OutboundDialer())
	require.Equal(t, original, http.DefaultClient.Transport)
}

func TestSetOutboundUserAgent(t *testing.T) {
	t.Cleanup(func() { SetOutboundUserAgent("") })

	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := &http.Client{Transport: WrapOutboundRoundTripper(srv.Client().Transport)}

	// Configured User-Agent always overrides even when the caller set one.
	const browserUA = "Mozilla/5.0 TestBrowser/1.0"
	SetOutboundUserAgent(browserUA)
	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	req.Header.Set("User-Agent", "caller-ua/1.0")

	resp, err := client.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, browserUA, gotUA)
	// Caller's request must not be mutated.
	require.Equal(t, "caller-ua/1.0", req.Header.Get("User-Agent"))

	// When unset, caller's User-Agent passes through unchanged.
	SetOutboundUserAgent("")
	resp, err = client.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, "caller-ua/1.0", gotUA)
}
