package netutil

import (
	"context"
	"crypto/tls"
	"math/rand"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// userAgents is a rotation pool used for every outbound HTTP request and for
// passive-source API calls, to spread fingerprints and dodge naive blocks.
var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
}

// RandomUA returns a random browser user-agent string.
func RandomUA() string {
	return userAgents[rand.Intn(len(userAgents))]
}

// resolvers is a pool of fast public DNS servers rotated per lookup so no single
// resolver sees the full brute-force volume.
var resolvers = []string{
	"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53",
	"1.0.0.1:53", "8.8.4.4:53", "208.67.222.222:53",
	"64.6.64.6:53", "8.26.56.26:53",
}

var rrCounter uint64

// NewResolver builds a *net.Resolver that dials a rotating public DNS server.
func NewResolver(timeout time.Duration) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			i := atomic.AddUint64(&rrCounter, 1)
			srv := resolvers[int(i)%len(resolvers)]
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, "udp", srv)
		},
	}
}

// NewHTTPClient builds a client tuned for probing: short timeouts, no cert
// verification (targets often have broken/self-signed certs), and capped
// redirects so we can read the real status code.
func NewHTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       20 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ExpectContinueTimeout: time.Second,
		DisableKeepAlives:     false,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// Jitter sleeps for a random fraction of base, used to desynchronise request
// bursts against rate limiters.
func Jitter(base time.Duration) {
	if base <= 0 {
		return
	}
	time.Sleep(time.Duration(rand.Int63n(int64(base))))
}
