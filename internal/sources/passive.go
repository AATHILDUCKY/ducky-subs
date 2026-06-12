package sources

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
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

// Source is one passive OSINT provider.
type Source struct {
	Name string
	Fetch func(ctx context.Context, domain string, c *http.Client) ([]string, error)
}

// Native lists the built-in HTTP passive sources (no external binaries needed).
func Native() []Source {
	return []Source{
		{"crt.sh", crtsh},
		{"alienvault", alienvault},
		{"hackertarget", hackertarget},
		{"rapiddns", rapiddns},
		{"anubis", anubis},
		{"wayback", wayback},
		{"certspotter", certspotter},
		{"threatcrowd", threatcrowd},
	}
}

// RunPassive fan-outs every native source plus any available external tools and
// streams discoveries into res.
func RunPassive(ctx context.Context, res *model.Result, timeout time.Duration) {
	client := netutil.NewHTTPClient(timeout)
	var wg sync.WaitGroup

	run := func(name string, fn func() ([]string, error)) {
		defer wg.Done()
		found, err := fn()
		if err != nil {
			ui.Dimf("%s: %v", name, err)
			return
		}
		n := 0
		for _, h := range found {
			if res.Add(h, name) {
				n++
			}
		}
		ui.OKf("%-14s %s new (%d returned)", name, color(n), len(found))
	}

	for _, s := range Native() {
		wg.Add(1)
		s := s
		go run(s.Name, func() ([]string, error) {
			cctx, cancel := context.WithTimeout(ctx, timeout*4)
			defer cancel()
			return s.Fetch(cctx, res.Apex(), client)
		})
	}

	for _, ext := range ExternalPassive() {
		if !ext.Available() {
			continue
		}
		wg.Add(1)
		ext := ext
		go run(ext.Name, func() ([]string, error) {
			return ext.Run(ctx, res.Apex(), timeout*8)
		})
	}

	wg.Wait()
}

func color(n int) string { return fmt.Sprintf("%d", n) }

// ---- helpers ---------------------------------------------------------------

func get(ctx context.Context, c *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", netutil.RandomUA())
	req.Header.Set("Accept", "*/*")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 40<<20))
}

var hostRe = regexp.MustCompile(`(?i)[a-z0-9_]([a-z0-9_\-\.]{0,253})\.[a-z]{2,63}`)

func grepHosts(text, apex string) []string {
	set := map[string]struct{}{}
	for _, m := range hostRe.FindAllString(text, -1) {
		n := model.Normalize(m)
		if n != "" && (n == apex || strings.HasSuffix(n, "."+apex)) {
			set[n] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

// ---- individual sources ----------------------------------------------------

func crtsh(ctx context.Context, domain string, c *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	body, err := get(ctx, c, url)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		NameValue string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return grepHosts(string(body), domain), nil
	}
	set := map[string]struct{}{}
	for _, r := range rows {
		for _, line := range strings.Split(r.NameValue, "\n") {
			set[line] = struct{}{}
		}
		set[r.CommonName] = struct{}{}
	}
	return keys(set), nil
}

func alienvault(ctx context.Context, domain string, c *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns", domain)
	body, err := get(ctx, c, url)
	if err != nil {
		return nil, err
	}
	var data struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(data.PassiveDNS))
	for _, r := range data.PassiveDNS {
		out = append(out, r.Hostname)
	}
	return out, nil
}

func hackertarget(ctx context.Context, domain string, c *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", domain)
	body, err := get(ctx, c, url)
	if err != nil {
		return nil, err
	}
	if strings.Contains(string(body), "API count exceeded") {
		return nil, fmt.Errorf("rate limited")
	}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(body)))
	for sc.Scan() {
		if i := strings.Index(sc.Text(), ","); i > 0 {
			out = append(out, sc.Text()[:i])
		}
	}
	return out, nil
}

func rapiddns(ctx context.Context, domain string, c *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1", domain)
	body, err := get(ctx, c, url)
	if err != nil {
		return nil, err
	}
	return grepHosts(string(body), domain), nil
}

func anubis(ctx context.Context, domain string, c *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://jldc.me/anubis/subdomains/%s", domain)
	body, err := get(ctx, c, url)
	if err != nil {
		return nil, err
	}
	var out []string
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func wayback(ctx context.Context, domain string, c *http.Client) ([]string, error) {
	url := fmt.Sprintf("http://web.archive.org/cdx/search/cdx?url=*.%s/*&output=text&fl=original&collapse=urlkey&limit=50000", domain)
	body, err := get(ctx, c, url)
	if err != nil {
		return nil, err
	}
	return grepHosts(string(body), domain), nil
}

func certspotter(ctx context.Context, domain string, c *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain)
	body, err := get(ctx, c, url)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.DNSNames...)
	}
	return out, nil
}

func threatcrowd(ctx context.Context, domain string, c *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://www.threatcrowd.org/searchApi/v2/domain/report/?domain=%s", domain)
	body, err := get(ctx, c, url)
	if err != nil {
		return nil, err
	}
	var data struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, err
	}
	return data.Subdomains, nil
}

func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
