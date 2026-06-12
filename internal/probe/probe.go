package probe

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"ducky-subs/internal/model"
	"ducky-subs/internal/netutil"
	"ducky-subs/internal/ui"
)

// Prober checks which hosts answer over HTTP/HTTPS, mimicking httpx/httprobe.
type Prober struct {
	res     *model.Result
	client  *http.Client
	threads int
	jitter  time.Duration
}

func New(res *model.Result, threads int, timeout, jitter time.Duration) *Prober {
	return &Prober{
		res:     res,
		client:  netutil.NewHTTPClient(timeout),
		threads: threads,
		jitter:  jitter,
	}
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// Run probes every known host on https then http, recording status/title/server.
func (p *Prober) Run(ctx context.Context) int {
	hosts := p.res.Names()
	cnt := ui.NewCounter("probing http(s)", len(hosts))

	jobs := make(chan string, p.threads*2)
	var alive int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < p.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				ok := p.probeHost(ctx, h)
				cnt.Inc()
				if ok {
					cnt.Hit()
					mu.Lock()
					alive++
					mu.Unlock()
				}
			}
		}()
	}
	for _, h := range hosts {
		jobs <- h
	}
	close(jobs)
	wg.Wait()
	cnt.Done()
	return alive
}

func (p *Prober) probeHost(ctx context.Context, host string) bool {
	for _, scheme := range []string{"https", "http"} {
		netutil.Jitter(p.jitter)
		if sc, title, server, ok := p.try(ctx, scheme, host); ok {
			p.res.Update(host, func(sd *model.Subdomain) {
				sd.Alive = true
				sd.Scheme = scheme
				sd.StatusCode = sc
				sd.Title = title
				sd.Server = server
			})
			ui.Live(scheme, host, sc, title, server)
			return true
		}
	}
	return false
}

func (p *Prober) try(ctx context.Context, scheme, host string) (int, string, string, bool) {
	url := scheme + "://" + host
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, "", "", false
	}
	req.Header.Set("User-Agent", netutil.RandomUA())
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, "", "", false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	title := ""
	if m := titleRe.FindSubmatch(body); m != nil {
		title = strings.TrimSpace(collapse(string(m[1])))
	}
	return resp.StatusCode, title, resp.Header.Get("Server"), true
}

func collapse(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	for strings.Contains(s, "  ") {
		s = strings.ReplaceAll(s, "  ", " ")
	}
	return strings.TrimSpace(s)
}
