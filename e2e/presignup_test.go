package e2e

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/cruxstack/cognito-hooks-go/internal/app"
	"github.com/cruxstack/cognito-hooks-go/internal/config"
)

func preSignUpEnv(t *testing.T, policy string, vars map[string]string) *env {
	t.Helper()
	all := map[string]string{
		"APP_PRESIGNUP_ENABLED":     "true",
		"APP_PRESIGNUP_POLICY_PATH": policy,
	}
	for k, v := range vars {
		all[k] = v
	}
	return newEnv(t, all)
}

func TestPreSignUp_AllowSetsResponseFlags(t *testing.T) {
	e := preSignUpEnv(t, policies+"presignup/auto-confirm.rego", nil)

	resp := e.mustHandle(preSignUpEvent("PreSignUp_SignUp", "9test8client7id6example", "e2e+1@example.com"))
	r, _ := resp["response"].(map[string]any)
	if r["autoConfirmUser"] != true || r["autoVerifyEmail"] != false || r["autoVerifyPhone"] != false {
		t.Errorf("response = %v, want only autoConfirmUser", r)
	}
	if resp["triggerSource"] != "PreSignUp_SignUp" || resp["userName"] != "8a1b2c3d-0000-4000-8000-000000000001" {
		t.Errorf("response event = %v, want the request event with the response set", resp)
	}

	resp = e.mustHandle(preSignUpEvent("PreSignUp_SignUp", "1example23456789", "emma@example.com"))
	if r, _ := resp["response"].(map[string]any); r["autoConfirmUser"] != false {
		t.Errorf("response = %v, want no flags for other clients", r)
	}
}

// Cognito shows the error message to the user: "PreSignUp failed with error
// <message>."
func TestPreSignUp_DenyReasonReachesTheUser(t *testing.T) {
	e := preSignUpEnv(t, policies+"presignup/domains.rego", nil)

	_, err := e.handle(preSignUpEvent("PreSignUp_SignUp", "1example23456789", "mallory@mailinator.test"))
	if err == nil || err.Error() != "Sign-up is limited to example.com and example.org addresses." {
		t.Errorf("err = %v, want the policy's reason", err)
	}
	e.mustHandle(preSignUpEvent("PreSignUp_SignUp", "1example23456789", "emma@example.com"))
}

// A policy that fails at evaluation time rejects the sign-up instead of
// letting it through, and doesn't leak policy details to the user.
func TestPreSignUp_BrokenPolicyFailsClosed(t *testing.T) {
	for name, src := range map[string]string{
		"conflicting results": "package cognito_hook_presignup\n\nresult := {\"actions\": [\"signup.allow\"]}\n\nresult := {\"actions\": [\"signup.deny\"]} if input.userAttributes.email\n",
		"undefined result":    "package cognito_hook_presignup\n\nresult := {\"actions\": [\"signup.allow\"]} if input.never\n",
		"unknown action":      "package cognito_hook_presignup\n\nresult := {\"actions\": [\"signup.accept\"]}\n",
		"no decision":         "package cognito_hook_presignup\n\nresult := {\"actions\": [\"user.confirm\"]}\n",
		"v0 result":           "package cognito_hook_presignup\n\nresult := {\"action\": \"allow\"}\n",
	} {
		t.Run(name, func(t *testing.T) {
			e := preSignUpEnv(t, writePolicy(t, src), nil)
			_, err := e.handle(preSignUpEvent("PreSignUp_SignUp", "1example23456789", "emma@example.com"))
			if err == nil || err.Error() != "the sign-up policy failed" {
				t.Errorf("err = %v, want the generic policy failure", err)
			}
		})
	}
}

func TestPreSignUp_EmailVerification(t *testing.T) {
	vars := map[string]string{
		"APP_EMAIL_VERIFICATION_ENABLED":          "true",
		"APP_EMAIL_VERIFICATION_ALLOWLIST":        "Example.com",
		"APP_SENDGRID_EMAIL_VERIFICATION_API_KEY": "SG.verify",
	}
	e := preSignUpEnv(t, policies+"presignup/verification.rego", vars)
	e.sendgrid.respond("bounce@invalid.test", map[string]any{"verdict": "Invalid", "score": 0.01})
	e.sendgrid.respond("temp@mailinator.test", map[string]any{
		"verdict": "Risky", "score": 0.4,
		"checks": map[string]any{"domain": map[string]any{"is_suspected_disposable_address": true}},
	})

	if _, err := e.handle(preSignUpEvent("PreSignUp_SignUp", "web", "bounce@invalid.test")); err == nil ||
		!strings.Contains(err.Error(), "can receive email") {
		t.Errorf("undeliverable: err = %v, want a denial", err)
	}
	if _, err := e.handle(preSignUpEvent("PreSignUp_SignUp", "web", "temp@mailinator.test")); err == nil ||
		!strings.Contains(err.Error(), "Disposable") {
		t.Errorf("disposable: err = %v, want a denial", err)
	}
	e.mustHandle(preSignUpEvent("PreSignUp_SignUp", "web", "liam@valid.test"))
	if got := e.sendgrid.validationCount(); got != 3 {
		t.Errorf("validations = %d, want 3", got)
	}

	// the allowlist and triggers that aren't listed skip SendGrid
	e.mustHandle(preSignUpEvent("PreSignUp_SignUp", "web", "emma@example.com"))
	e.mustHandle(preSignUpEvent("PreSignUp_AdminCreateUser", "CLIENT_ID_NOT_APPLICABLE", "bounce@invalid.test"))
	if got := e.sendgrid.validationCount(); got != 3 {
		t.Errorf("validations = %d, want still 3", got)
	}
}

// A SendGrid outage must not block sign-ups: the policy runs without
// input.emailVerification.
func TestPreSignUp_VerificationUnavailable(t *testing.T) {
	e := preSignUpEnv(t, policies+"presignup/verification.rego", map[string]string{
		"APP_EMAIL_VERIFICATION_ENABLED":          "true",
		"APP_SENDGRID_EMAIL_VERIFICATION_API_KEY": "SG.verify",
	})
	e.sendgrid.fail(http.StatusUnauthorized)

	e.mustHandle(preSignUpEvent("PreSignUp_SignUp", "web", "bounce@invalid.test"))
	if got := e.sendgrid.validationCount(); got != 1 {
		t.Errorf("validations = %d, want 1", got)
	}
}

func TestPreSignUp_InvalidPolicyFailsAtStartup(t *testing.T) {
	tests := map[string]string{
		"syntax error":       "package cognito_hook_presignup\n\nresult := {\n",
		"rego v0":            "package cognito_hook_presignup\n\nresult = {\"actions\": [\"signup.allow\"]} { true }\n",
		"misspelled package": "package cognito_hooks_presignup\n\nresult := {\"actions\": [\"signup.allow\"]}\n",
		"misspelled rule":    "package cognito_hook_presignup\n\nresults := {\"actions\": [\"signup.allow\"]}\n",
	}
	for name, src := range tests {
		t.Run(name, func(t *testing.T) {
			cfg, err := config.Load(func(k string) (string, bool) {
				v, ok := map[string]string{"APP_PRESIGNUP_ENABLED": "true", "APP_PRESIGNUP_POLICY_PATH": writePolicy(t, src)}[k]
				return v, ok
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := app.New(context.Background(), cfg, aws.Config{}); err == nil {
				t.Error("app.New() succeeded, want a policy compile error")
			}
		})
	}
}

// The built-in list, the domains in the environment and in a file, and the
// exclusions reach the policy as input.emailDomain.
func TestPreSignUp_DisposableEmailDomains(t *testing.T) {
	echo := "package cognito_hook_presignup\n\n" +
		`result := {"actions": [{"action": "signup.deny", "reason": json.marshal(object.get(input, "emailDomain", null))}]}`
	e := preSignUpEnv(t, writePolicy(t, echo), map[string]string{
		"APP_DISPOSABLE_EMAIL_DOMAINS":         "env.example.org",
		"APP_DISPOSABLE_EMAIL_DOMAINS_PATH":    writeFile(t, "domains.txt", "# disposable domains\n\nfile.example.org\n"),
		"APP_DISPOSABLE_EMAIL_DOMAINS_EXCLUDE": "yopmail.com, team.mailinator.com",
	})

	for email, want := range map[string]string{
		"emma@mailinator.com":        `{"disposable":true,"domain":"mailinator.com","match":"mailinator.com","source":"builtin"}`,
		"emma@mail.mailinator.com":   `{"disposable":true,"domain":"mail.mailinator.com","match":"mailinator.com","source":"builtin"}`,
		"emma@a.env.example.org":     `{"disposable":true,"domain":"a.env.example.org","match":"env.example.org","source":"custom"}`,
		"emma@File.Example.org":      `{"disposable":true,"domain":"file.example.org","match":"file.example.org","source":"custom"}`,
		"emma@yopmail.com":           `{"disposable":false,"domain":"yopmail.com","match":"yopmail.com","source":"exclude"}`,
		"emma@a.team.mailinator.com": `{"disposable":false,"domain":"a.team.mailinator.com","match":"team.mailinator.com","source":"exclude"}`,
		"emma@example.com":           `{"disposable":false,"domain":"example.com"}`,
		"not an address":             "null",
	} {
		if _, err := e.handle(preSignUpEvent("PreSignUp_SignUp", "web", email)); err == nil || err.Error() != want {
			t.Errorf("%s: emailDomain = %v, want %s", email, err, want)
		}
	}
	if _, err := e.handle(preSignUpEvent("PreSignUp_ExternalProvider", "web", "emma@mailinator.com")); err == nil || !strings.Contains(err.Error(), `"disposable":true`) {
		t.Errorf("federated sign-up: emailDomain = %v, want it for every trigger", err)
	}
}

// disposable.rego denies self sign-up at a disposable domain, with a reason
// for the user.
func TestPreSignUp_DisposableDomainIsDenied(t *testing.T) {
	e := preSignUpEnv(t, policies+"presignup/disposable.rego", map[string]string{
		"APP_DISPOSABLE_EMAIL_DOMAINS":         "temp.example.org",
		"APP_DISPOSABLE_EMAIL_DOMAINS_EXCLUDE": "yopmail.com",
	})

	for _, email := range []string{"liam@mailinator.com", "liam@Mail.Mailinator.com", "liam@temp.example.org"} {
		if _, err := e.handle(preSignUpEvent("PreSignUp_SignUp", "web", email)); err == nil ||
			err.Error() != "Disposable email addresses can't be used to sign up." {
			t.Errorf("%s: err = %v, want the policy's reason", email, err)
		}
	}
	e.mustHandle(preSignUpEvent("PreSignUp_SignUp", "web", "emma@example.com"))
	e.mustHandle(preSignUpEvent("PreSignUp_SignUp", "web", "liam@yopmail.com"))
	e.mustHandle(preSignUpEvent("PreSignUp_AdminCreateUser", "CLIENT_ID_NOT_APPLICABLE", "liam@mailinator.com"))
}

// A bad entry or a list that can't be read stops the function at startup.
func TestPreSignUp_InvalidDisposableEmailDomainsFailAtStartup(t *testing.T) {
	load := func(vars map[string]string) (*config.Config, error) {
		vars["APP_PRESIGNUP_ENABLED"] = "true"
		vars["APP_PRESIGNUP_POLICY_PATH"] = policies + "presignup/allow.rego"
		return config.Load(func(k string) (string, bool) { v, ok := vars[k]; return v, ok })
	}

	_, err := load(map[string]string{
		"APP_DISPOSABLE_EMAIL_DOMAINS":         "*.example.org",
		"APP_DISPOSABLE_EMAIL_DOMAINS_EXCLUDE": "user@example.org",
	})
	if err == nil || !strings.Contains(err.Error(), "APP_DISPOSABLE_EMAIL_DOMAINS: ") || !strings.Contains(err.Error(), "APP_DISPOSABLE_EMAIL_DOMAINS_EXCLUDE: ") {
		t.Errorf("config.Load() = %v, want both lists' problems", err)
	}

	for name, tt := range map[string]struct{ path, want string }{
		"missing file": {filepath.Join(t.TempDir(), "missing.txt"), "no such file"},
		"bad line":     {writeFile(t, "domains.txt", "ok.example.org\nuser@example.org\n"), `domains.txt:2: "user@example.org" is an address`},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := load(map[string]string{"APP_DISPOSABLE_EMAIL_DOMAINS_PATH": tt.path})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := app.New(context.Background(), cfg, aws.Config{}); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("app.New() = %v, want an error that mentions %q", err, tt.want)
			}
		})
	}
}

func writePolicy(t *testing.T, src string) string {
	t.Helper()
	return writeFile(t, "policy.rego", src)
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
