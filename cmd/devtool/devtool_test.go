package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const examples = "../../examples/"

// decode reads the JSON objects devtool prints, one after another.
func decode[T any](t *testing.T, out *bytes.Buffer) []T {
	t.Helper()
	var all []T
	dec := json.NewDecoder(out)
	for {
		var v T
		if err := dec.Decode(&v); err == io.EOF {
			return all
		} else if err != nil {
			t.Fatal(err)
		}
		all = append(all, v)
	}
}

func outcomes(t *testing.T, args ...string) ([]string, error) {
	t.Helper()
	var out bytes.Buffer
	err := evalCmd(context.Background(), args, &out)
	var got []string
	for _, r := range decode[evalResult](t, &out) {
		got = append(got, r.Outcome)
	}
	return got, err
}

func TestEval(t *testing.T) {
	tests := map[string]struct {
		args []string
		want []string
	}{
		"presignup": {
			args: []string{"-presignup-policy", examples + "policies/presignup/domains.rego", "-events", examples + "events/presignup.json"},
			want: []string{"signup.allow", "signup.deny: Sign-up is limited to example.com and example.org addresses.", "signup.allow", "signup.allow", "signup.allow", "signup.deny: Sign-up is limited to example.com and example.org addresses."},
		},
		"presignup disposable": {
			args: []string{"-presignup-policy", examples + "policies/presignup/disposable.rego", "-events", examples + "events/presignup.json"},
			want: []string{"signup.allow", "signup.allow", "signup.allow", "signup.allow", "signup.allow", "signup.deny: Disposable email addresses can't be used to sign up."},
		},
		"presignup flags": {
			args: []string{"-presignup-policy", examples + "policies/presignup/auto-confirm.rego", "-events", examples + "events/presignup.json"},
			want: []string{"signup.allow", "signup.allow", "signup.allow", "signup.allow", "signup.allow, user.confirm", "signup.allow"},
		},
		"verdict applies to the verified triggers only": {
			args: []string{"-presignup-policy", examples + "policies/presignup/verification.rego", "-verdict", "invalid", "-events", examples + "events/presignup.json"},
			want: []string{"signup.deny: Enter an email address that can receive email.", "signup.deny: Enter an email address that can receive email.", "signup.allow", "signup.allow", "signup.deny: Enter an email address that can receive email.", "signup.deny: Enter an email address that can receive email."},
		},
		"postconfirmation": {
			args: []string{"-postconfirmation-policy", examples + "policies/postconfirmation/skip-clients.rego", "-events", examples + "events/postconfirmation.json"},
			want: []string{"password.replace", "password.replace", "password.skip: federated user", "password.skip: end-to-end test client"},
		},
		"postconfirmation without a policy": {
			args: []string{"-events", examples + "events/postconfirmation.json"},
			want: []string{"password.replace", "password.replace", "password.skip: federated user", "password.replace"},
		},
		"preauthentication": {
			args: []string{"-preauthentication-policy", examples + "policies/preauthentication/skip-users.rego", "-events", examples + "events/preauthentication.json"},
			want: []string{"password.replace", "password.skip: federated user", "password.skip: unconfirmed user", "password.skip: user not found", "password.skip: end-to-end test user", "password.skip: end-to-end test user"},
		},
		"preauthentication without a policy": {
			args: []string{"-events", examples + "events/preauthentication.json"},
			want: []string{"password.replace", "password.skip: federated user", "password.skip: unconfirmed user", "password.skip: user not found", "password.replace", "password.replace"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := outcomes(t, tt.args...)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("outcomes =\n  %q\nwant\n  %q", got, tt.want)
			}
		})
	}
}

// eval can't look up a status the event lacks, so it says what the hook does.
func TestEval_PreAuthenticationWithoutAStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	event := `{"triggerSource": "PreAuthentication_Authentication", "userName": "emma", "request": {"userAttributes": {"email": "emma@example.com"}}}`
	if err := os.WriteFile(path, []byte(event), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := outcomes(t, "-events", path)
	if err != nil || len(got) != 1 || !strings.Contains(got[0], "unless AdminGetUser finds a federated or unconfirmed user") {
		t.Errorf("outcomes = %q, %v", got, err)
	}
}

func TestEval_FailsOnPolicyErrors(t *testing.T) {
	// PreSignUp events without a PreSignUp policy
	got, err := outcomes(t, "-events", examples+"events/presignup.json")
	if err == nil || !strings.Contains(err.Error(), "6 of 6 events failed") {
		t.Errorf("err = %v, want every event to fail", err)
	}
	if len(got) != 6 || got[0] != "error" {
		t.Errorf("outcomes = %q", got)
	}

	if _, err := outcomes(t, "-presignup-policy", examples+"policies/presignup/allow.rego", "-verdict", "maybe", "-events", examples+"events/presignup.json"); err == nil {
		t.Error("expected an error for an unknown verdict")
	}
}

// eval fills emailDomain from the built-in list, extended by the flags that
// mirror the settings.
func TestEval_EmailDomain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path, []byte("# disposable domains\npartner.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := evalCmd(context.Background(), []string{
		"-presignup-policy", examples + "policies/presignup/allow.rego", "-show-input",
		"-disposable-email-domains", "mailinator.test",
		"-disposable-email-domains-path", path,
		"-disposable-email-domains-exclude", "gmail.test",
		"-events", examples + "events/presignup.json",
	}, &out)
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]string{
		"emma@example.com":        `{"disposable":false,"domain":"example.com"}`,
		"mallory@mailinator.test": `{"disposable":true,"domain":"mailinator.test","match":"mailinator.test","source":"custom"}`,
		"noah@partner.test":       `{"disposable":true,"domain":"partner.test","match":"partner.test","source":"custom"}`,
		"olivia@gmail.test":       `{"disposable":false,"domain":"gmail.test","match":"gmail.test","source":"exclude"}`,
		"e2e+1@example.com":       `{"disposable":false,"domain":"example.com"}`,
		"liam@mailinator.com":     `{"disposable":true,"domain":"mailinator.com","match":"mailinator.com","source":"builtin"}`,
	}
	results := decode[evalResult](t, &out)
	if len(results) != len(want) {
		t.Fatalf("%d results for %d events", len(results), len(want))
	}
	for _, r := range results {
		in, _ := r.Input.(map[string]any)
		attrs, _ := in["userAttributes"].(map[string]any)
		email, _ := attrs["email"].(string)
		got, _ := json.Marshal(in["emailDomain"])
		if string(got) != want[email] {
			t.Errorf("%s: emailDomain = %s, want %s", email, got, want[email])
		}
	}

	if _, err := outcomes(t, "-presignup-policy", examples+"policies/presignup/allow.rego", "-disposable-email-domains", "*.example.org", "-events", examples+"events/presignup.json"); err == nil ||
		!strings.Contains(err.Error(), "has a wildcard") {
		t.Errorf("err = %v, want the bad entry", err)
	}
}

func TestRun(t *testing.T) {
	t.Setenv("APP_LOG_LEVEL", "error")
	t.Setenv("APP_PRESIGNUP_ENABLED", "true")
	t.Setenv("APP_PRESIGNUP_POLICY_PATH", examples+"policies/presignup/domains.rego")
	t.Setenv("APP_POSTCONFIRMATION_ENABLED", "true")
	t.Setenv("APP_PREAUTHENTICATION_ENABLED", "true")
	t.Setenv("APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED", "true")
	t.Setenv("APP_PREAUTHENTICATION_ROTATE_BEFORE", "2026-11-01T00:00:00Z")
	t.Setenv("APP_PREAUTHENTICATION_ROTATION_TABLE", "rotations")

	var out bytes.Buffer
	if err := runCmd(context.Background(), []string{"-env", "", "-events", examples + "events/presignup.json"}, &out); err != nil {
		t.Fatal(err)
	}
	results := decode[runResult](t, &out)
	if len(results) != 6 || results[0].Response == nil || results[1].Denied == "" {
		t.Errorf("results = %+v, want the second sign-up denied", results)
	}

	out.Reset()
	if err := runCmd(context.Background(), []string{"-env", "", "-events", examples + "events/postconfirmation.json"}, &out); err != nil {
		t.Fatal(err)
	}
	if results := decode[runResult](t, &out); len(results) != 4 || results[0].Error != "" {
		t.Errorf("results = %+v", results)
	}

	out.Reset()
	if err := runCmd(context.Background(), []string{"-env", "", "-events", examples + "events/preauthentication.json"}, &out); err != nil {
		t.Fatal(err)
	}
	if results := decode[runResult](t, &out); len(results) != 6 || results[0].Response == nil {
		t.Errorf("results = %+v, want every sign-in allowed", results)
	}
}

// run reads the disposable email domain settings from the .env file.
func TestRun_DisposableEmailDomainsFromEnvFile(t *testing.T) {
	env := filepath.Join(t.TempDir(), ".env")
	vars := "APP_LOG_LEVEL=error\n" +
		"APP_PRESIGNUP_ENABLED=true\n" +
		"APP_PRESIGNUP_POLICY_PATH=" + examples + "policies/presignup/disposable.rego\n" +
		"APP_DISPOSABLE_EMAIL_DOMAINS=mailinator.test\n"
	if err := os.WriteFile(env, []byte(vars), 0o600); err != nil {
		t.Fatal(err)
	}
	// the file sets these in the environment; restore them after the test
	for _, k := range []string{"APP_LOG_LEVEL", "APP_PRESIGNUP_ENABLED", "APP_PRESIGNUP_POLICY_PATH", "APP_DISPOSABLE_EMAIL_DOMAINS"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}

	var out bytes.Buffer
	if err := runCmd(context.Background(), []string{"-env", env, "-events", examples + "events/presignup.json"}, &out); err != nil {
		t.Fatal(err)
	}
	var denied []int
	for _, r := range decode[runResult](t, &out) {
		if r.Denied != "" {
			denied = append(denied, r.Index)
		}
	}
	if !slices.Equal(denied, []int{1, 5}) {
		t.Errorf("denied events = %v, want the mailinator.test and mailinator.com sign-ups", denied)
	}
}

func TestRun_ConfigurationErrors(t *testing.T) {
	t.Setenv("APP_POLICY_PATH", "policy.rego")
	err := runCmd(context.Background(), []string{"-env", "", "-events", examples + "events/presignup.json"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "APP_POLICY_PATH was removed") {
		t.Errorf("err = %v, want a configuration error", err)
	}
}
