package sources

import (
	"bufio"
	"bytes"
	"context"
	"os/exec"
	"time"
)

// ExternalTool wraps a third-party subdomain binary if the user has it installed.
type ExternalTool struct {
	Name string
	Bin  string
	Args func(domain string) []string
}

// ExternalPassive returns the optional external passive enumerators. They are
// used only when present on PATH, so the tool stays useful out of the box but
// gets stronger when the classic toolkit is installed.
func ExternalPassive() []ExternalTool {
	return []ExternalTool{
		{
			Name: "subfinder",
			Bin:  "subfinder",
			Args: func(d string) []string { return []string{"-silent", "-all", "-d", d} },
		},
		{
			Name: "assetfinder",
			Bin:  "assetfinder",
			Args: func(d string) []string { return []string{"--subs-only", d} },
		},
		{
			Name: "findomain",
			Bin:  "findomain",
			Args: func(d string) []string { return []string{"-t", d, "-q"} },
		},
		{
			Name: "amass",
			Bin:  "amass",
			Args: func(d string) []string { return []string{"enum", "-passive", "-nocolor", "-d", d} },
		},
	}
}

// Available reports whether the binary is on PATH.
func (e ExternalTool) Available() bool {
	_, err := exec.LookPath(e.Bin)
	return err == nil
}

// Run executes the tool and returns its stdout lines.
func (e ExternalTool) Run(ctx context.Context, domain string, timeout time.Duration) ([]string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, e.Bin, e.Args(domain)...)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil && out.Len() == 0 {
		return nil, err
	}
	var lines []string
	sc := bufio.NewScanner(&out)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		if l := sc.Text(); l != "" {
			lines = append(lines, l)
		}
	}
	return lines, nil
}
