package crawl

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

// Crawler does a bounded recursive crawl of the target, scraping page bodies,
// links, scripts and other attributes for in-scope subdomains.
type Crawler struct {
	res      *model.Result
	client   *http.Client
	depth    int
	maxPages int
	jitter   time.Duration

	mu      sync.Mutex
	visited map[string]struct{}
	pages   int
}

func New(res *model.Result, depth, maxPages int, timeout, jitter time.Duration) *Crawler {
	return &Crawler{
		res:      res,
		client:   netutil.NewHTTPClient(timeout),
		depth:    depth,
		maxPages: maxPages,
		jitter:   jitter,
		visited:  map[string]struct{}{},
	}
}

var (
	// matches href/src/action targets
	urlAttrRe = regexp.MustCompile(`(?i)(?:href|src|action|data-src|content)\s*=\s*["']([^"']+)["']`)
	// matches any in-text hostname-like token
	hostRe = regexp.MustCompile(`(?i)([a-z0-9_][a-z0-9_\-\.]{0,253}\.[a-z]{2,63})`)
	// matches bare urls in scripts/json
	bareURLRe = regexp.MustCompile(`(?i)https?://([a-z0-9_\-\.]+\.[a-z]{2,63})`)
)

// Run seeds the crawl from common entrypoints and recurses up to depth.
func (c *Crawler) Run(ctx context.Context) {
	apex := c.res.Apex()
	seeds := []string{
		"https://" + apex,
		"http://" + apex,
		"https://www." + apex,
	}
	// also crawl any already-known live-looking hosts at depth 0
	for _, n := range c.res.Names() {
		seeds = append(seeds, "https://"+n)
	}

	cnt := ui.NewCounter("crawling pages", c.maxPages)
	defer cnt.Done()

	queue := dedupeSeeds(seeds)
	for d := 0; d <= c.depth; d++ {
		if len(queue) == 0 {
			break
		}
		next := c.crawlLayer(ctx, queue, cnt)
		queue = next
	}
}

func (c *Crawler) crawlLayer(ctx context.Context, urls []string, cnt *ui.Counter) []string {
	const workers = 12
	jobs := make(chan string)
	var mu sync.Mutex
	nextSet := map[string]struct{}{}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range jobs {
				links := c.fetch(ctx, u, cnt)
				mu.Lock()
				for _, l := range links {
					nextSet[l] = struct{}{}
				}
				mu.Unlock()
			}
		}()
	}
	for _, u := range urls {
		if c.over() {
			break
		}
		jobs <- u
	}
	close(jobs)
	wg.Wait()

	out := make([]string, 0, len(nextSet))
	for k := range nextSet {
		out = append(out, k)
	}
	return out
}

func (c *Crawler) over() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pages >= c.maxPages
}

func (c *Crawler) fetch(ctx context.Context, rawURL string, cnt *ui.Counter) []string {
	host := model.Normalize(rawURL)
	c.mu.Lock()
	if _, seen := c.visited[host+strings.TrimPrefix(rawURL, "http")]; seen {
		c.mu.Unlock()
		return nil
	}
	if c.pages >= c.maxPages {
		c.mu.Unlock()
		return nil
	}
	c.visited[host+strings.TrimPrefix(rawURL, "http")] = struct{}{}
	c.pages++
	c.mu.Unlock()

	netutil.Jitter(c.jitter)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", netutil.RandomUA())
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err := c.client.Do(req)
	if err != nil {
		cnt.Inc()
		return nil
	}
	defer resp.Body.Close()
	cnt.Inc()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return nil
	}
	text := string(body)

	// 1. harvest every in-scope hostname from the page content
	c.harvest(text, rawURL)

	// 2. collect in-scope links to continue crawling
	return c.extractLinks(text, rawURL)
}

// harvest extracts in-scope subdomains from arbitrary text (html, js, json).
func (c *Crawler) harvest(text, _ string) string {
	apex := c.res.Apex()
	add := func(h string) {
		n := model.Normalize(h)
		if n == "" {
			return
		}
		if n == apex || strings.HasSuffix(n, "."+apex) {
			if c.res.Add(n, "crawl") {
				ui.Found(n, "crawl")
			}
		}
	}
	for _, m := range hostRe.FindAllString(text, -1) {
		add(m)
	}
	for _, m := range bareURLRe.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	return ""
}

func (c *Crawler) extractLinks(text, base string) []string {
	apex := c.res.Apex()
	out := map[string]struct{}{}
	for _, m := range urlAttrRe.FindAllStringSubmatch(text, -1) {
		raw := strings.TrimSpace(m[1])
		if raw == "" || strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "tel:") || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "#") {
			continue
		}
		abs := resolveURL(base, raw)
		host := model.Normalize(abs)
		if host == apex || strings.HasSuffix(host, "."+apex) {
			out[abs] = struct{}{}
		}
	}
	res := make([]string, 0, len(out))
	for u := range out {
		res = append(res, u)
	}
	return res
}

// resolveURL turns a possibly-relative link into an absolute one.
func resolveURL(base, ref string) string {
	switch {
	case strings.HasPrefix(ref, "http://"), strings.HasPrefix(ref, "https://"):
		return ref
	case strings.HasPrefix(ref, "//"):
		return "https:" + ref
	case strings.HasPrefix(ref, "/"):
		return strings.TrimSuffix(schemeHost(base), "/") + ref
	default:
		return strings.TrimSuffix(schemeHost(base), "/") + "/" + ref
	}
}

func schemeHost(u string) string {
	scheme := "https://"
	if strings.HasPrefix(u, "http://") {
		scheme = "http://"
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if i := strings.Index(rest, "/"); i >= 0 {
		rest = rest[:i]
	}
	return scheme + rest
}

func dedupeSeeds(s []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(s))
	for _, u := range s {
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}
