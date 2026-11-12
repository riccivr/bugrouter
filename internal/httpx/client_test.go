package httpx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/riccivr/bugrouter/internal/version"
)

func TestClientUserAgent(t *testing.T) {
	var capturedUA, capturedAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedUA = r.Header.Get("User-Agent")
		capturedAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"status":"ok"}`)
	}))
	defer srv.Close()

	client := NewTestClient(time.Second)
	var dst map[string]string
	if err := client.GetJSON(context.Background(), srv.URL, &dst); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	expectedUA := version.UserAgent()
	if capturedUA != expectedUA {
		t.Errorf("User-Agent = %q, want %q", capturedUA, expectedUA)
	}
	if capturedAccept != "application/json" {
		t.Errorf("Accept = %q, want application/json", capturedAccept)
	}
	if dst["status"] != "ok" {
		t.Errorf("dst[status] = %q, want ok", dst["status"])
	}
}

func TestClientGetBytesPlainText(t *testing.T) {
	const content = "Contact: https://example.com/security\n"
	var capturedAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, content)
	}))
	defer srv.Close()

	client := NewTestClient(time.Second)
	data, err := client.GetBytes(context.Background(), srv.URL, "text/plain")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if capturedAccept != "text/plain" {
		t.Errorf("Accept = %q, want text/plain", capturedAccept)
	}
	if string(data) != content {
		t.Errorf("body = %q, want %q", string(data), content)
	}
}

func TestClientBlocksLoopbackByDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, `{"status":"leaked"}`)
	}))
	defer srv.Close()

	client := NewClient(time.Second)
	var dst map[string]string
	err := client.GetJSON(context.Background(), srv.URL, &dst)
	if err == nil {
		t.Fatal("expected error blocking loopback host, got nil")
	}
	if !strings.Contains(err.Error(), "blocked connection to private or loopback address") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestClientTimeoutCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		fmt.Fprintln(w, `{"status":"slow"}`)
	}))
	defer srv.Close()

	client := NewTestClient(30 * time.Millisecond)
	var dst map[string]string
	err := client.GetJSON(context.Background(), srv.URL, &dst)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
}

func TestClientRateLimitError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprintln(w, `{"error":"slow down"}`)
	}))
	defer srv.Close()

	client := NewTestClient(time.Second)
	var dst map[string]string
	err := client.GetJSON(context.Background(), srv.URL, &dst)
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	var rle *RateLimitError
	if !errors.As(err, &rle) {
		t.Fatalf("expected RateLimitError, got %T: %v", err, err)
	}
	if rle.StatusCode != http.StatusTooManyRequests {
		t.Errorf("StatusCode = %d, want %d", rle.StatusCode, http.StatusTooManyRequests)
	}
	if rle.Duration != 60*time.Second {
		t.Errorf("Duration = %v, want 60s", rle.Duration)
	}
	if rle.RetryAfter != "60" {
		t.Errorf("RetryAfter = %q, want 60", rle.RetryAfter)
	}
}

func TestClientOversizedPayload(t *testing.T) {
	largeBody := `{"payload":"` + strings.Repeat("A", 1024) + `"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, largeBody)
	}))
	defer srv.Close()

	client := NewTestClient(time.Second)
	client.maxBodyBytes = 64

	var dst map[string]string
	err := client.GetJSON(context.Background(), srv.URL, &dst)
	if err == nil {
		t.Fatal("expected error on oversized payload, got nil")
	}
}

func TestClientGetBytesWithHeaders(t *testing.T) {
	var capturedAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "authenticated")
	}))
	defer srv.Close()

	client := NewTestClient(time.Second)
	data, err := client.GetBytesWithHeaders(context.Background(), srv.URL, "text/plain", map[string]string{
		"Authorization": "Bearer my-secret-token",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(data) != "authenticated" {
		t.Errorf("body = %q, want authenticated", string(data))
	}
	if capturedAuth != "Bearer my-secret-token" {
		t.Errorf("Authorization = %q, want Bearer my-secret-token", capturedAuth)
	}
}

func TestClientStripsAuthHeadersOnCrossHostRedirect(t *testing.T) {
	var capturedAuth, capturedPrivateToken string

	destServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		capturedPrivateToken = r.Header.Get("PRIVATE-TOKEN")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "redirected-ok")
	}))
	defer destServer.Close()

	destURL := strings.Replace(destServer.URL, "127.0.0.1", "localhost", 1)

	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destURL, http.StatusFound)
	}))
	defer redirectServer.Close()

	client := NewTestClient(time.Second)
	data, err := client.GetBytesWithHeaders(context.Background(), redirectServer.URL, "text/plain", map[string]string{
		"Authorization": "Bearer secret123",
		"PRIVATE-TOKEN": "glpat-secret456",
	})
	if err != nil {
		t.Fatalf("GetBytesWithHeaders failed: %v", err)
	}
	if string(data) != "redirected-ok" {
		t.Errorf("data = %q, want redirected-ok", string(data))
	}
	if capturedAuth != "" {
		t.Errorf("Authorization header leaked across hosts: %q", capturedAuth)
	}
	if capturedPrivateToken != "" {
		t.Errorf("PRIVATE-TOKEN header leaked across hosts: %q", capturedPrivateToken)
	}
}

func TestClientStripsAuthHeadersOnPortOrSchemeRedirect(t *testing.T) {
	var capturedAuth, capturedPrivateToken string
	destServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		capturedPrivateToken = r.Header.Get("PRIVATE-TOKEN")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "redirect-dest-ok")
	}))
	defer destServer.Close()

	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destServer.URL, http.StatusFound)
	}))
	defer redirectServer.Close()

	client := NewTestClient(time.Second)
	data, err := client.GetBytesWithHeaders(context.Background(), redirectServer.URL, "text/plain", map[string]string{
		"Authorization": "Bearer secret-port-token",
		"PRIVATE-TOKEN": "glpat-secret-port-token",
	})
	if err != nil {
		t.Fatalf("GetBytesWithHeaders failed: %v", err)
	}
	if string(data) != "redirect-dest-ok" {
		t.Errorf("data = %q, want redirect-dest-ok", string(data))
	}
	if capturedAuth != "" {
		t.Errorf("Authorization header leaked across ports on same host: %q", capturedAuth)
	}
	if capturedPrivateToken != "" {
		t.Errorf("PRIVATE-TOKEN header leaked across ports on same host: %q", capturedPrivateToken)
	}

	checkRedirect := client.httpClient.CheckRedirect
	reqHTTPS, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com/api", nil)
	if err != nil {
		t.Fatalf("create https req: %v", err)
	}
	reqHTTP, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com/api", nil)
	if err != nil {
		t.Fatalf("create http req: %v", err)
	}
	reqHTTP.Header.Set("Authorization", "Bearer secret-scheme-token")
	reqHTTP.Header.Set("PRIVATE-TOKEN", "glpat-secret-scheme-token")

	if err := checkRedirect(reqHTTP, []*http.Request{reqHTTPS}); err != nil {
		t.Fatalf("checkRedirect returned unexpected error: %v", err)
	}
	if reqHTTP.Header.Get("Authorization") != "" {
		t.Errorf("Authorization header leaked across scheme downgrade: %q", reqHTTP.Header.Get("Authorization"))
	}
	if reqHTTP.Header.Get("PRIVATE-TOKEN") != "" {
		t.Errorf("PRIVATE-TOKEN header leaked across scheme downgrade: %q", reqHTTP.Header.Get("PRIVATE-TOKEN"))
	}
}

func TestSSRFDialerAllIPValidation(t *testing.T) {
	client := NewClient(time.Second)

	client.lookupIP = func(ctx context.Context, network, host string) ([]net.IP, error) {
		return []net.IP{
			net.ParseIP("93.184.216.34"),
			net.ParseIP("10.0.0.1"),
		}, nil
	}

	dialed := false
	client.dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = true
		c1, c2 := net.Pipe()
		defer c2.Close()
		return c1, nil
	}

	transport := client.httpClient.Transport.(*http.Transport)
	_, err := transport.DialContext(context.Background(), "tcp", "example.com:80")
	if err == nil {
		t.Fatal("expected error blocking mixed DNS resolution containing private IP, got nil")
	}
	if !strings.Contains(err.Error(), "blocked connection to private or loopback address") {
		t.Errorf("unexpected error message: %v", err)
	}
	if dialed {
		t.Error("expected no dial attempt when any resolved IP is private")
	}
}

func TestSSRFDialerSequentialFallback(t *testing.T) {
	client := NewClient(time.Second)

	client.lookupIP = func(ctx context.Context, network, host string) ([]net.IP, error) {
		return []net.IP{
			net.ParseIP("203.0.113.1"),
			net.ParseIP("203.0.113.2"),
		}, nil
	}

	var dialedAddrs []string
	client.dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialedAddrs = append(dialedAddrs, addr)
		if strings.HasPrefix(addr, "203.0.113.1:") {
			return nil, errors.New("connection refused")
		}
		c1, c2 := net.Pipe()
		defer c2.Close()
		return c1, nil
	}

	transport := client.httpClient.Transport.(*http.Transport)
	conn, err := transport.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("expected fallback connection to succeed, got error: %v", err)
	}
	defer conn.Close()

	if len(dialedAddrs) != 2 {
		t.Fatalf("expected 2 dialed addresses, got %d: %v", len(dialedAddrs), dialedAddrs)
	}
	if dialedAddrs[0] != "203.0.113.1:80" {
		t.Errorf("dialedAddrs[0] = %q, want 203.0.113.1:80", dialedAddrs[0])
	}
	if dialedAddrs[1] != "203.0.113.2:80" {
		t.Errorf("dialedAddrs[1] = %q, want 203.0.113.2:80", dialedAddrs[1])
	}
}

func TestClientDetects403RateLimit(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", time.Now().Add(5*time.Minute).Unix()))
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"message":"API rate limit exceeded"}`)
	}))
	defer ts.Close()

	client := NewTestClient(time.Second)
	_, err := client.GetBytes(context.Background(), ts.URL, "application/json")
	var rlErr *RateLimitError
	if !errors.As(err, &rlErr) {
		t.Fatalf("expected *RateLimitError on 403 rate limit, got: %v", err)
	}
	if rlErr.StatusCode != http.StatusForbidden {
		t.Errorf("StatusCode = %d, want 403", rlErr.StatusCode)
	}
	if rlErr.Duration <= 0 {
		t.Errorf("expected positive Duration from X-RateLimit-Reset, got %v", rlErr.Duration)
	}
}
