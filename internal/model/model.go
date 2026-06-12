package model

import (
	"sort"
	"strings"
	"sync"
)

// Mode controls which enumeration phases run.
type Mode int

const (
	ModeBoth Mode = iota // passive + active (default)
	ModePassive
	ModeActive
)

func (m Mode) String() string {
	switch m {
	case ModePassive:
		return "passive"
	case ModeActive:
		return "active"
	default:
		return "passive+active"
	}
}

// Subdomain holds everything we learn about a single host.
type Subdomain struct {
	Name    string   // fqdn, lowercased, no trailing dot
	Sources []string // which modules discovered it (crt.sh, brute, crawl, ...)

	Resolved bool     // has at least one A/AAAA record
	IPs      []string // resolved addresses
	CNAME    string   // canonical name, if any

	// HTTP probe results
	Alive      bool
	StatusCode int
	Scheme     string // http / https
	Title      string
	Server     string
	Tech       string

	// takeover analysis
	Vulnerable bool
	TakeoverBy string // service fingerprint name
}

// Result is the concurrency-safe accumulator shared across all modules.
type Result struct {
	mu     sync.Mutex
	apex   string
	hosts  map[string]*Subdomain
	srcCnt map[string]int
}

func NewResult(apex string) *Result {
	return &Result{
		apex:   strings.ToLower(apex),
		hosts:  make(map[string]*Subdomain),
		srcCnt: make(map[string]int),
	}
}

func (r *Result) Apex() string { return r.apex }

// Add registers a discovered host against a source. It normalises the name and
// silently drops anything that is not within the target apex domain.
func (r *Result) Add(raw, source string) bool {
	name := Normalize(raw)
	if name == "" || !r.InScope(name) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	sd, ok := r.hosts[name]
	if !ok {
		sd = &Subdomain{Name: name}
		r.hosts[name] = sd
	}
	if !contains(sd.Sources, source) {
		sd.Sources = append(sd.Sources, source)
		r.srcCnt[source]++
	}
	return !ok // true when this was a brand new host
}

// InScope reports whether name belongs to the target apex.
func (r *Result) InScope(name string) bool {
	return name == r.apex || strings.HasSuffix(name, "."+r.apex)
}

// Update mutates a host record under lock.
func (r *Result) Update(name string, fn func(*Subdomain)) {
	name = Normalize(name)
	r.mu.Lock()
	defer r.mu.Unlock()
	if sd, ok := r.hosts[name]; ok {
		fn(sd)
	}
}

// Names returns every discovered host name, sorted.
func (r *Result) Names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.hosts))
	for n := range r.hosts {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// All returns a sorted snapshot of every host record.
func (r *Result) All() []*Subdomain {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*Subdomain, 0, len(r.hosts))
	for _, sd := range r.hosts {
		cp := *sd
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (r *Result) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.hosts)
}

// SourceCounts reports how many hosts each source contributed.
func (r *Result) SourceCounts() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]int, len(r.srcCnt))
	for k, v := range r.srcCnt {
		out[k] = v
	}
	return out
}

// Normalize cleans a raw host string into a comparable fqdn.
func Normalize(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	// strip scheme / path / port that sometimes leaks in from crawl sources
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	// must look like a hostname
	if s == "" || strings.ContainsAny(s, " \t,\"'<>()") || !strings.Contains(s, ".") {
		return ""
	}
	return s
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}
