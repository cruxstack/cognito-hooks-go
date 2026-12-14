// Package disposable tells whether an email domain belongs to a disposable
// (throwaway) email service. The PreSignUp hook passes the result to its
// policy as input.emailDomain.
//
// The built-in list is vendored from
// https://github.com/disposable-email-domains/disposable-email-domains (CC0)
// by "make update-disposable-domains". Operators can add domains to it and
// exclude domains from it.
package disposable

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"iter"
	"os"
	"strings"

	"golang.org/x/net/idna"
)

//go:embed disposable_email_blocklist.conf
var builtin string

// Sources of the entry that decided a lookup, reported in Result.Source.
const (
	SourceBuiltin = "builtin"
	SourceCustom  = "custom"
	SourceExclude = "exclude"
)

// Result is the outcome of looking up one domain.
type Result struct {
	// Domain is the normalized domain.
	Domain     string `json:"domain"`
	Disposable bool   `json:"disposable"`
	// Match is the entry that decided: the domain or its closest listed
	// parent. Empty when no entry matched.
	Match string `json:"match,omitempty"`
	// Source is the list Match is in. Empty when no entry matched.
	Source string `json:"source,omitempty"`
}

// Loader loads the entries of one list when the function starts. A remote
// list would be another Loader.
type Loader interface {
	Load(ctx context.Context) ([]string, error)
}

// Config lists the operator's lists. The built-in list is always loaded.
type Config struct {
	// Custom lists add disposable domains.
	Custom []Loader
	// Exclude lists hold domains that are never disposable.
	Exclude []Loader
}

// List answers lookups. It is safe for concurrent use.
type List struct {
	// entries maps each entry to its source. For an entry in several lists,
	// exclude wins over custom, and custom over builtin.
	entries map[string]string
}

// New loads the built-in list and the lists in cfg, and reports every
// problem with them.
func New(ctx context.Context, cfg Config) (*List, error) {
	l := &List{entries: make(map[string]string, strings.Count(builtin, "\n"))}
	// the tests check that the built-in entries are normalized
	for _, d := range entries(builtin) {
		l.entries[d] = SourceBuiltin
	}

	var errs []error
	for _, list := range []struct {
		loaders []Loader
		source  string
	}{{cfg.Custom, SourceCustom}, {cfg.Exclude, SourceExclude}} {
		for _, loader := range list.loaders {
			ds, err := loader.Load(ctx)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			for _, d := range ds {
				l.entries[d] = list.source
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return l, nil
}

// Lookup normalizes domain and looks it up with each of its parents, so
// x.mailinator.com matches mailinator.com. The longest matching entry
// decides. It returns nil when domain isn't a valid domain name.
func (l *List) Lookup(domain string) *Result {
	d, err := Normalize(domain)
	if err != nil {
		return nil
	}
	r := &Result{Domain: d}
	for s := d; ; {
		if source, ok := l.entries[s]; ok {
			r.Disposable, r.Match, r.Source = source != SourceExclude, s, source
			return r
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return r
		}
		s = s[i+1:]
	}
}

// profile maps a domain as a lookup would, which also lowercases it, and
// rejects names DNS can't hold.
var profile = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.VerifyDNSLength(true))

// Normalize returns domain lowercased, without a trailing dot, and with
// international labels in ASCII (xn--) form.
func Normalize(domain string) (string, error) {
	return profile.ToASCII(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}

// ParseEntry normalizes an entry for a list: a bare domain, such as
// example.com, which also matches its subdomains.
func ParseEntry(s string) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.Contains(s, "@"):
		return "", fmt.Errorf("%q is an address: list its domain", s)
	case strings.Contains(s, "*"):
		return "", fmt.Errorf("%q has a wildcard: list the domain, which matches its subdomains", s)
	}
	d, err := Normalize(s)
	switch {
	case err != nil:
		return "", fmt.Errorf("%q is not a domain", s)
	case !strings.Contains(d, "."):
		return "", fmt.Errorf("%q is a top-level domain: list domains such as example.com", s)
	}
	return d, nil
}

// Domains is a list of entries, such as from an environment variable.
type Domains []string

func (ds Domains) Load(context.Context) ([]string, error) {
	out := make([]string, 0, len(ds))
	var errs []error
	for _, s := range ds {
		d, err := ParseEntry(s)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, d)
	}
	return out, join(errs)
}

// File is the path of a list with one entry per line. # starts a comment,
// and blank lines are ignored.
type File string

func (f File) Load(context.Context) ([]string, error) {
	data, err := os.ReadFile(string(f))
	if err != nil {
		return nil, err
	}
	var out []string
	var errs []error
	for n, s := range entries(string(data)) {
		d, err := ParseEntry(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s:%d: %w", f, n, err))
			continue
		}
		out = append(out, d)
	}
	return out, join(errs)
}

// entries yields the line number and text of each entry in a list.
func entries(data string) iter.Seq2[int, string] {
	return func(yield func(int, string) bool) {
		n := 0
		for line := range strings.Lines(data) {
			n++
			line, _, _ = strings.Cut(line, "#")
			if line = strings.TrimSpace(line); line != "" && !yield(n, line) {
				return
			}
		}
	}
}

// maxErrors caps the problems reported for one list, so a wrong file
// doesn't flood the log.
const maxErrors = 10

func join(errs []error) error {
	if len(errs) > maxErrors {
		errs = append(errs[:maxErrors:maxErrors], fmt.Errorf("and %d more", len(errs)-maxErrors))
	}
	return errors.Join(errs...)
}
