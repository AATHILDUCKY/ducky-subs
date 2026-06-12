package active

import (
	"bufio"
	"context"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"ducky-subs/internal/model"
	"ducky-subs/internal/netutil"
	"ducky-subs/internal/ui"
)

// Engine performs DNS-based active enumeration.
type Engine struct {
	res     *model.Result
	threads int
	timeout time.Duration

	wildcardIPs map[string]struct{}
	hasWildcard bool
}

func New(res *model.Result, threads int, timeout time.Duration) *Engine {
	return &Engine{
		res:         res,
		threads:     threads,
		timeout:     timeout,
		wildcardIPs: map[string]struct{}{},
	}
}

// DetectWildcard probes random hostnames to learn whether the zone answers
// everything (wildcard DNS), so brute-force noise can be filtered out.
func (e *Engine) DetectWildcard(ctx context.Context) {
	r := netutil.NewResolver(e.timeout)
	const probes = 3
	for i := 0; i < probes; i++ {
		rnd := fmt.Sprintf("ducky-%d-%d.%s", rand.Int63(), time.Now().UnixNano(), e.res.Apex())
		cctx, cancel := context.WithTimeout(ctx, e.timeout)
		ips, err := r.LookupHost(cctx, rnd)
		cancel()
		if err == nil && len(ips) > 0 {
			e.hasWildcard = true
			for _, ip := range ips {
				e.wildcardIPs[ip] = struct{}{}
			}
		}
	}
	if e.hasWildcard {
		ui.Warnf("wildcard DNS detected — filtering %d catch-all IP(s)", len(e.wildcardIPs))
	}
}

// Bruteforce resolves wordlist+apex permutations concurrently.
func (e *Engine) Bruteforce(ctx context.Context, wordlist string) error {
	words, err := loadWordlist(wordlist)
	if err != nil {
		return err
	}
	ui.Step("loaded %d wordlist entries", len(words))

	cnt := ui.NewCounter("brute-forcing dns", len(words))
	defer cnt.Done()

	jobs := make(chan string, e.threads*2)
	var wg sync.WaitGroup
	for i := 0; i < e.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := netutil.NewResolver(e.timeout)
			for word := range jobs {
				host := word + "." + e.res.Apex()
				ips := e.resolve(ctx, r, host)
				cnt.Inc()
				if len(ips) == 0 {
					continue
				}
				cnt.Hit()
				if e.res.Add(host, "brute") {
					e.res.Update(host, func(sd *model.Subdomain) {
						sd.Resolved = true
						sd.IPs = ips
					})
				}
			}
		}()
	}
	for _, w := range words {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return ctx.Err()
		case jobs <- w:
		}
	}
	close(jobs)
	wg.Wait()
	return nil
}

// ResolveAll resolves every already-known host (from passive/crawl) and marks
// which ones actually exist in DNS.
func (e *Engine) ResolveAll(ctx context.Context) {
	names := e.res.Names()
	cnt := ui.NewCounter("resolving hosts", len(names))
	defer cnt.Done()

	jobs := make(chan string, e.threads*2)
	var wg sync.WaitGroup
	for i := 0; i < e.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := netutil.NewResolver(e.timeout)
			for host := range jobs {
				ips := e.resolve(ctx, r, host)
				cname := e.lookupCNAME(ctx, r, host)
				cnt.Inc()
				if len(ips) > 0 {
					cnt.Hit()
				}
				e.res.Update(host, func(sd *model.Subdomain) {
					sd.Resolved = len(ips) > 0
					sd.IPs = ips
					if cname != "" && !strings.EqualFold(strings.TrimSuffix(cname, "."), host) {
						sd.CNAME = strings.TrimSuffix(cname, ".")
					}
				})
			}
		}()
	}
	for _, n := range names {
		jobs <- n
	}
	close(jobs)
	wg.Wait()
}

// resolve returns non-wildcard A/AAAA addresses for host.
func (e *Engine) resolve(ctx context.Context, r *net.Resolver, host string) []string {
	cctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	addrs, err := r.LookupHost(cctx, host)
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		if e.hasWildcard {
			if _, isWild := e.wildcardIPs[a]; isWild {
				continue
			}
		}
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

func (e *Engine) lookupCNAME(ctx context.Context, r *net.Resolver, host string) string {
	cctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	cname, err := r.LookupCNAME(cctx, host)
	if err != nil {
		return ""
	}
	return cname
}

func loadWordlist(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("wordlist: %w", err)
	}
	defer f.Close()
	seen := map[string]struct{}{}
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		w := strings.TrimSpace(strings.ToLower(sc.Text()))
		if w == "" || strings.HasPrefix(w, "#") {
			continue
		}
		w = strings.TrimPrefix(w, ".")
		if _, ok := seen[w]; ok {
			continue
		}
		seen[w] = struct{}{}
		out = append(out, w)
	}
	return out, sc.Err()
}
