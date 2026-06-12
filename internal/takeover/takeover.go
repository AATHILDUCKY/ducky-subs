package takeover

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"ducky-subs/internal/model"
	"ducky-subs/internal/netutil"
	"ducky-subs/internal/ui"
)

// fingerprint describes a service that is prone to dangling-DNS takeover.
type fingerprint struct {
	Service  string
	CNAMEs   []string // CNAME suffixes pointing at the service
	Evidence []string // body strings shown when the resource is unclaimed
}

// fingerprints is a curated subset of the well-known can-i-take-over-xyz set.
var fingerprints = []fingerprint{
	{"GitHub Pages", []string{"github.io"}, []string{"There isn't a GitHub Pages site here", "For root URLs (like http://example.com/) you must provide an index.html file"}},
	{"AWS S3", []string{"s3.amazonaws.com", "s3-website", "amazonaws.com"}, []string{"The specified bucket does not exist", "NoSuchBucket"}},
	{"Heroku", []string{"herokuapp.com", "herokudns.com", "herokussl.com"}, []string{"No such app", "herokucdn.com/error-pages/no-such-app.html"}},
	{"Amazon CloudFront", []string{"cloudfront.net"}, []string{"ERROR: The request could not be satisfied", "Bad request."}},
	{"Fastly", []string{"fastly.net"}, []string{"Fastly error: unknown domain", "Please check that this domain has been added to a service"}},
	{"Shopify", []string{"myshopify.com"}, []string{"Sorry, this shop is currently unavailable", "Only one step left!"}},
	{"GitLab Pages", []string{"gitlab.io"}, []string{"The page you're looking for could not be found"}},
	{"Pantheon", []string{"pantheonsite.io"}, []string{"The gods are wise, but do not know of the site which you seek", "404 error unknown site!"}},
	{"Tumblr", []string{"domains.tumblr.com"}, []string{"Whatever you were looking for doesn't currently exist at this address", "There's nothing here."}},
	{"WordPress", []string{"wordpress.com"}, []string{"Do you want to register"}},
	{"Bitbucket", []string{"bitbucket.io"}, []string{"Repository not found"}},
	{"Ghost", []string{"ghost.io"}, []string{"The thing you were looking for is no longer here, or never was"}},
	{"Surge.sh", []string{"surge.sh"}, []string{"project not found"}},
	{"Netlify", []string{"netlify.app", "netlify.com"}, []string{"Not Found - Request ID", "Not found"}},
	{"Zendesk", []string{"zendesk.com"}, []string{"Help Center Closed"}},
	{"Unbounce", []string{"unbouncepages.com"}, []string{"The requested URL was not found on this server"}},
	{"Readme.io", []string{"readme.io"}, []string{"Project doesnt exist... yet!"}},
	{"Cargo", []string{"cargocollective.com"}, []string{"404 Not Found"}},
	{"Webflow", []string{"proxy-ssl.webflow.com", "webflow.io"}, []string{"The page you are looking for doesn't exist or has been moved"}},
	{"Helpjuice", []string{"helpjuice.com"}, []string{"We could not find what you're looking for"}},
	{"Helpscout", []string{"helpscoutdocs.com"}, []string{"No settings were found for this company"}},
	{"Tilda", []string{"tilda.ws"}, []string{"Please renew your subscription"}},
	{"Wix", []string{"wixdns.net"}, []string{"Error ConnectYourDomain occurred"}},
	{"Azure", []string{"azurewebsites.net", "cloudapp.net", "trafficmanager.net", "blob.core.windows.net", "azureedge.net"}, []string{"404 Web Site not found", "The specified blob does not exist"}},
}

// Scanner inspects hosts whose CNAME points at a known service and confirms a
// takeover window by matching the unclaimed-resource fingerprint in the body.
type Scanner struct {
	res     *model.Result
	client  *http.Client
	threads int
}

func New(res *model.Result, threads int, timeout time.Duration) *Scanner {
	return &Scanner{res: res, client: netutil.NewHTTPClient(timeout), threads: threads}
}

// Run scans every host and returns the vulnerable ones.
func (s *Scanner) Run(ctx context.Context) []*model.Subdomain {
	hosts := s.res.All()
	cnt := ui.NewCounter("checking takeovers", len(hosts))

	jobs := make(chan *model.Subdomain, s.threads*2)
	var mu sync.Mutex
	var vuln []*model.Subdomain
	var wg sync.WaitGroup
	for i := 0; i < s.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sd := range jobs {
				cnt.Inc()
				if fp, ok := s.check(ctx, sd); ok {
					cnt.Hit()
					s.res.Update(sd.Name, func(x *model.Subdomain) {
						x.Vulnerable = true
						x.TakeoverBy = fp.Service
					})
					ui.Takeover(sd.Name, fp.Service, firstNonEmpty(sd.CNAME, "—"))
					mu.Lock()
					sd.Vulnerable = true
					sd.TakeoverBy = fp.Service
					vuln = append(vuln, sd)
					mu.Unlock()
				}
			}
		}()
	}
	for _, sd := range hosts {
		jobs <- sd
	}
	close(jobs)
	wg.Wait()
	cnt.Done()
	return vuln
}

func (s *Scanner) check(ctx context.Context, sd *model.Subdomain) (fingerprint, bool) {
	cname := strings.ToLower(sd.CNAME)
	// Find a candidate service by CNAME first (highest signal), else try all.
	var candidates []fingerprint
	if cname != "" {
		for _, fp := range fingerprints {
			for _, suffix := range fp.CNAMEs {
				if strings.Contains(cname, suffix) {
					candidates = append(candidates, fp)
				}
			}
		}
	}
	if len(candidates) == 0 {
		// Without a matching CNAME there is no dangling-DNS signal; skip to keep
		// false positives low. A resolvable host with no CNAME isn't takeoverable.
		if cname == "" {
			return fingerprint{}, false
		}
		candidates = fingerprints
	}

	body := s.fetchBody(ctx, sd.Name)
	if body == "" {
		return fingerprint{}, false
	}
	for _, fp := range candidates {
		for _, ev := range fp.Evidence {
			if strings.Contains(body, ev) {
				return fp, true
			}
		}
	}
	return fingerprint{}, false
}

func (s *Scanner) fetchBody(ctx context.Context, host string) string {
	for _, scheme := range []string{"https", "http"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", netutil.RandomUA())
		resp, err := s.client.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
		resp.Body.Close()
		if len(b) > 0 {
			return string(b)
		}
	}
	return ""
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
