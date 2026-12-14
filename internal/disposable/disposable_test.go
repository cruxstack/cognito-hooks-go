package disposable

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func newList(t testing.TB, cfg Config) *List {
	t.Helper()
	l, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"mailinator.com":          "mailinator.com",
		"Mailinator.COM":          "mailinator.com",
		"mailinator.com.":         "mailinator.com",
		"mailinator。com":          "mailinator.com",
		"bücher.example":          "xn--bcher-kva.example",
		"BÜCHER.example":          "xn--bcher-kva.example",
		"xn--bcher-kva.example":   "xn--bcher-kva.example",
		"XN--BCHER-KVA.EXAMPLE.":  "xn--bcher-kva.example",
		"mail.bücher.example.org": "mail.xn--bcher-kva.example.org",
	} {
		if got, err := Normalize(in); err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v, want %q", in, got, err, want)
		}
	}

	for _, in := range []string{
		"", ".", "mailinator.com..", ".mailinator.com", "mailinator..com",
		"mail inator.com", "mail_inator.com", "[127.0.0.1]", "user@mailinator.com",
		strings.Repeat("a", 64) + ".com",
	} {
		if got, err := Normalize(in); err == nil {
			t.Errorf("Normalize(%q) = %q, want an error", in, got)
		}
	}
}

func TestParseEntry(t *testing.T) {
	if got, err := ParseEntry(" Example.ORG. "); err != nil || got != "example.org" {
		t.Errorf("ParseEntry() = %q, %v", got, err)
	}

	for in, want := range map[string]string{
		"user@mailinator.com":    "is an address",
		"*.mailinator.com":       "has a wildcard",
		"com":                    "is a top-level domain",
		"https://mailinator.com": "is not a domain",
		"mail inator.com":        "is not a domain",
		"":                       "is not a domain",
	} {
		if _, err := ParseEntry(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseEntry(%q) = %v, want an error that %s", in, err, want)
		}
	}
}

func TestLookup(t *testing.T) {
	l := newList(t, Config{
		Custom: []Loader{
			Domains{"temp.example.org", "bücher.example", "both.example.org", "mailinator.com"},
			Domains{"temp.example.net"},
		},
		Exclude: []Loader{
			Domains{"team.mailinator.com", "yopmail.com", "both.example.org", "example.net"},
		},
	})

	tests := map[string]*Result{
		"mailinator.com":              {Domain: "mailinator.com", Disposable: true, Match: "mailinator.com", Source: SourceCustom},
		"guerrillamail.com":           {Domain: "guerrillamail.com", Disposable: true, Match: "guerrillamail.com", Source: SourceBuiltin},
		"x.y.GuerrillaMail.com.":      {Domain: "x.y.guerrillamail.com", Disposable: true, Match: "guerrillamail.com", Source: SourceBuiltin},
		"xguerrillamail.com":          {Domain: "xguerrillamail.com"},
		"guerrillamail.com.example":   {Domain: "guerrillamail.com.example"},
		"example.com":                 {Domain: "example.com"},
		"temp.example.org":            {Domain: "temp.example.org", Disposable: true, Match: "temp.example.org", Source: SourceCustom},
		"a.temp.example.org":          {Domain: "a.temp.example.org", Disposable: true, Match: "temp.example.org", Source: SourceCustom},
		"example.org":                 {Domain: "example.org"},
		"BÜCHER.example":              {Domain: "xn--bcher-kva.example", Disposable: true, Match: "xn--bcher-kva.example", Source: SourceCustom},
		"mail.xn--bcher-kva.example":  {Domain: "mail.xn--bcher-kva.example", Disposable: true, Match: "xn--bcher-kva.example", Source: SourceCustom},
		"yopmail.com":                 {Domain: "yopmail.com", Match: "yopmail.com", Source: SourceExclude},
		"both.example.org":            {Domain: "both.example.org", Match: "both.example.org", Source: SourceExclude},
		"team.mailinator.com":         {Domain: "team.mailinator.com", Match: "team.mailinator.com", Source: SourceExclude},
		"a.team.mailinator.com":       {Domain: "a.team.mailinator.com", Match: "team.mailinator.com", Source: SourceExclude},
		"other.mailinator.com":        {Domain: "other.mailinator.com", Disposable: true, Match: "mailinator.com", Source: SourceCustom},
		"a.temp.example.net":          {Domain: "a.temp.example.net", Disposable: true, Match: "temp.example.net", Source: SourceCustom},
		"a.example.net":               {Domain: "a.example.net", Match: "example.net", Source: SourceExclude},
		"not a domain":                nil,
		"":                            nil,
		strings.Repeat("a", 64) + ".": nil,
	}
	for in, want := range tests {
		if got := l.Lookup(in); !reflect.DeepEqual(got, want) {
			t.Errorf("Lookup(%q) = %+v, want %+v", in, got, want)
		}
	}
}

func TestFile(t *testing.T) {
	path := writeFile(t, "# disposable domains\n\nTemp.example.org\r\n  mail.example.net  # a comment\n#*.example.com\n")
	got, err := File(path).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"temp.example.org", "mail.example.net"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Load() = %q, want %q", got, want)
	}
}

func TestFile_ReportsEveryBadLine(t *testing.T) {
	path := writeFile(t, "temp.example.org\nuser@mailinator.com\n\n*.example.net\n")
	_, err := File(path).Load(context.Background())
	if err == nil {
		t.Fatal("Load() succeeded, want an error")
	}
	for _, want := range []string{path + `:2: "user@mailinator.com" is an address`, path + `:4: "*.example.net" has a wildcard`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}

func TestFile_CapsErrors(t *testing.T) {
	path := writeFile(t, strings.Repeat("user@example.org\n", maxErrors+5))
	_, err := File(path).Load(context.Background())
	if err == nil || strings.Count(err.Error(), "is an address") != maxErrors || !strings.HasSuffix(err.Error(), "and 5 more") {
		t.Errorf("err = %v, want %d problems and a count of the rest", err, maxErrors)
	}
}

func TestNew_ReportsEveryProblem(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.txt")
	_, err := New(context.Background(), Config{
		Custom:  []Loader{Domains{"user@example.org", "example.org", "com"}, File(missing)},
		Exclude: []Loader{Domains{"*.example.net"}},
	})
	if err == nil {
		t.Fatal("New() succeeded, want an error")
	}
	for _, want := range []string{`"user@example.org" is an address`, `"com" is a top-level domain`, missing, `"*.example.net" has a wildcard`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}

func TestBuiltin(t *testing.T) {
	header := regexp.MustCompile(`(?m)^# Disposable email domains from https://github\.com/disposable-email-domains/disposable-email-domains\n` +
		`# commit [0-9a-f]{40} \(\d{4}-\d{2}-\d{2}\), CC0 1\.0: https://creativecommons\.org/publicdomain/zero/1\.0/\n`)
	if !header.MatchString(builtin) {
		t.Error("the list's header doesn't name its source, commit, date, and licence")
	}

	var prev string
	n := 0
	for line, d := range entries(builtin) {
		n++
		if got, err := ParseEntry(d); err != nil || got != d {
			t.Errorf("line %d: %q is not a normalized domain (%q, %v)", line, d, got, err)
		}
		if d <= prev {
			t.Errorf("line %d: %q is not sorted after %q, or is a duplicate", line, d, prev)
		}
		prev = d
	}
	if n < 1000 {
		t.Errorf("the list has %d domains", n)
	}
	if r := newList(t, Config{}).Lookup("mailinator.com"); r == nil || !r.Disposable || r.Source != SourceBuiltin {
		t.Errorf("Lookup(mailinator.com) = %+v", r)
	}
}

func BenchmarkNew(b *testing.B) {
	for b.Loop() {
		newList(b, Config{})
	}
}

func BenchmarkLookup(b *testing.B) {
	l := newList(b, Config{})
	for b.Loop() {
		l.Lookup("mail.example.com")
	}
}
