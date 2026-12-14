package config

import (
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
)

func load(vars map[string]string) (*Config, error) {
	return Load(func(k string) (string, bool) {
		v, ok := vars[k]
		return v, ok
	})
}

func TestLoad_Defaults(t *testing.T) {
	cfg, err := load(map[string]string{
		"APP_PRESIGNUP_ENABLED":     "true",
		"APP_PRESIGNUP_POLICY_PATH": "policy.rego",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		LogLevel:  slog.LevelInfo,
		PreSignUp: PreSignUp{Enabled: true, PolicyPath: "policy.rego"},
		EmailVerification: EmailVerification{
			Triggers: []string{"PreSignUp_SignUp"},
		},
		SendGrid: SendGrid{APIHost: "https://api.sendgrid.com"},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("config =\n  %+v\nwant\n  %+v", cfg, want)
	}
}

func TestLoad_Everything(t *testing.T) {
	cfg, err := load(map[string]string{
		"APP_LOG_LEVEL":                                   "DEBUG",
		"APP_PRESIGNUP_ENABLED":                           "true",
		"APP_PRESIGNUP_POLICY_PATH":                       " presignup.rego ",
		"APP_POSTCONFIRMATION_ENABLED":                    "1",
		"APP_POSTCONFIRMATION_POLICY_PATH":                "postconfirmation.rego",
		"APP_POSTCONFIRMATION_ROTATION_TABLE":             "rotations",
		"APP_PREAUTHENTICATION_ENABLED":                   "true",
		"APP_PREAUTHENTICATION_POLICY_PATH":               "preauthentication.rego",
		"APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED": "true",
		"APP_PREAUTHENTICATION_ROTATE_BEFORE":             "2026-11-01T00:00:00-05:00",
		"APP_PREAUTHENTICATION_ROTATION_TABLE":            "rotations",
		"APP_EMAIL_VERIFICATION_ENABLED":                  "true",
		"APP_EMAIL_VERIFICATION_FOR_TRIGGER_SOURCES":      "PreSignUp_SignUp, PreSignUp_AdminCreateUser,",
		"APP_EMAIL_VERIFICATION_ALLOWLIST":                "Example.com, internal.test",
		"APP_DISPOSABLE_EMAIL_DOMAINS":                    "temp.example.org, Mail.Example.net,",
		"APP_DISPOSABLE_EMAIL_DOMAINS_PATH":               " disposable-email-domains.txt ",
		"APP_DISPOSABLE_EMAIL_DOMAINS_EXCLUDE":            "mailinator.com",
		"APP_SENDGRID_API_HOST":                           "https://api.eu.sendgrid.com",
		"APP_SENDGRID_EMAIL_VERIFICATION_API_KEY":         "SG.key",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		LogLevel:         slog.LevelDebug,
		PreSignUp:        PreSignUp{Enabled: true, PolicyPath: "presignup.rego"},
		PostConfirmation: PostConfirmation{Enabled: true, PolicyPath: "postconfirmation.rego", RotationTable: "rotations"},
		PreAuthentication: PreAuthentication{
			Enabled:    true,
			PolicyPath: "preauthentication.rego",
			PasswordRotation: PasswordRotation{
				Enabled:      true,
				RotateBefore: time.Date(2026, 11, 1, 5, 0, 0, 0, time.UTC),
				Table:        "rotations",
			},
		},
		EmailVerification: EmailVerification{
			Enabled:   true,
			Triggers:  []string{"PreSignUp_SignUp", "PreSignUp_AdminCreateUser"},
			Allowlist: []string{"example.com", "internal.test"},
		},
		DisposableEmailDomains: DisposableEmailDomains{
			Domains: []string{"temp.example.org", "Mail.Example.net"},
			Path:    "disposable-email-domains.txt",
			Exclude: []string{"mailinator.com"},
		},
		SendGrid: SendGrid{APIHost: "https://api.eu.sendgrid.com", VerificationAPIKey: "SG.key"},
	}
	got, wantCutoff := cfg.PreAuthentication.PasswordRotation.RotateBefore, want.PreAuthentication.PasswordRotation.RotateBefore
	if !got.Equal(wantCutoff) {
		t.Errorf("rotate before = %v, want %v", got, wantCutoff)
	}
	cfg.PreAuthentication.PasswordRotation.RotateBefore = wantCutoff
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("config =\n  %+v\nwant\n  %+v", cfg, want)
	}
}

func TestLoad_PostConfirmationPolicyIsOptional(t *testing.T) {
	cfg, err := load(map[string]string{"APP_POSTCONFIRMATION_ENABLED": "true"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.PostConfirmation.Enabled || cfg.PostConfirmation.PolicyPath != "" {
		t.Errorf("post confirmation = %+v", cfg.PostConfirmation)
	}
}

// Verification and the disposable email domains only apply to PreSignUp, so
// their settings don't matter to a function that only runs PostConfirmation.
func TestLoad_PreSignUpSettingsAreIgnoredWithoutPreSignUp(t *testing.T) {
	_, err := load(map[string]string{
		"APP_POSTCONFIRMATION_ENABLED":               "true",
		"APP_EMAIL_VERIFICATION_ENABLED":             "true",
		"APP_EMAIL_VERIFICATION_FOR_TRIGGER_SOURCES": "SignUp",
		"APP_DISPOSABLE_EMAIL_DOMAINS":               "*.example.org",
	})
	if err != nil {
		t.Errorf("Load() = %v", err)
	}
}

func TestLoad_Errors(t *testing.T) {
	tests := map[string]struct {
		vars map[string]string
		want []string
	}{
		"nothing enabled": {
			vars: map[string]string{},
			want: []string{"at least one of APP_PRESIGNUP_ENABLED, APP_POSTCONFIRMATION_ENABLED, or APP_PREAUTHENTICATION_ENABLED must be true"},
		},
		"password rotation without a cutoff or table": {
			vars: map[string]string{
				"APP_PREAUTHENTICATION_ENABLED":                   "true",
				"APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED": "true",
			},
			want: []string{
				"APP_PREAUTHENTICATION_ROTATION_TABLE is required when APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED is true",
				"APP_PREAUTHENTICATION_ROTATE_BEFORE is required when APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED is true",
			},
		},
		"password rotation with an invalid cutoff": {
			vars: map[string]string{
				"APP_PREAUTHENTICATION_ENABLED":                   "true",
				"APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED": "true",
				"APP_PREAUTHENTICATION_ROTATE_BEFORE":             "2026-11-01",
				"APP_PREAUTHENTICATION_ROTATION_TABLE":            "rotations",
			},
			want: []string{`APP_PREAUTHENTICATION_ROTATE_BEFORE: "2026-11-01" is not an RFC 3339 timestamp`},
		},
		"password rotation with a cutoff in the future": {
			vars: map[string]string{
				"APP_PREAUTHENTICATION_ENABLED":                   "true",
				"APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED": "true",
				"APP_PREAUTHENTICATION_ROTATE_BEFORE":             "2999-01-01T00:00:00Z",
				"APP_PREAUTHENTICATION_ROTATION_TABLE":            "rotations",
			},
			want: []string{"APP_PREAUTHENTICATION_ROTATE_BEFORE: 2999-01-01T00:00:00Z is in the future"},
		},
		"invalid password rotation flag": {
			vars: map[string]string{
				"APP_PREAUTHENTICATION_ENABLED":                   "true",
				"APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED": "on",
			},
			want: []string{`APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED: "on" is not a boolean`},
		},
		"presignup without a policy": {
			vars: map[string]string{"APP_PRESIGNUP_ENABLED": "true"},
			want: []string{"APP_PRESIGNUP_POLICY_PATH is required"},
		},
		"invalid values": {
			vars: map[string]string{
				"APP_LOG_LEVEL":                "verbose",
				"APP_PRESIGNUP_ENABLED":        "yes",
				"APP_POSTCONFIRMATION_ENABLED": "true",
				"APP_SENDGRID_API_HOST":        "api.sendgrid.com",
			},
			want: []string{
				`APP_LOG_LEVEL: "verbose" must be one of`,
				`APP_PRESIGNUP_ENABLED: "yes" is not a boolean`,
				`APP_SENDGRID_API_HOST: "api.sendgrid.com" must be an https URL`,
			},
		},
		"verification without a key or with unknown triggers": {
			vars: map[string]string{
				"APP_PRESIGNUP_ENABLED":                      "true",
				"APP_PRESIGNUP_POLICY_PATH":                  "policy.rego",
				"APP_EMAIL_VERIFICATION_ENABLED":             "true",
				"APP_EMAIL_VERIFICATION_FOR_TRIGGER_SOURCES": "SignUp,PreSignUp_SignUp",
			},
			want: []string{
				"APP_SENDGRID_EMAIL_VERIFICATION_API_KEY is required",
				`APP_EMAIL_VERIFICATION_FOR_TRIGGER_SOURCES: unknown trigger source "SignUp"`,
			},
		},
		"invalid disposable email domains": {
			vars: map[string]string{
				"APP_PRESIGNUP_ENABLED":                "true",
				"APP_PRESIGNUP_POLICY_PATH":            "policy.rego",
				"APP_DISPOSABLE_EMAIL_DOMAINS":         "temp.example.org, user@example.org, *.example.net",
				"APP_DISPOSABLE_EMAIL_DOMAINS_EXCLUDE": "com, mailinator.com, exa mple.com",
			},
			want: []string{
				`APP_DISPOSABLE_EMAIL_DOMAINS: "user@example.org" is an address`,
				`APP_DISPOSABLE_EMAIL_DOMAINS: "*.example.net" has a wildcard`,
				`APP_DISPOSABLE_EMAIL_DOMAINS_EXCLUDE: "com" is a top-level domain`,
				`APP_DISPOSABLE_EMAIL_DOMAINS_EXCLUDE: "exa mple.com" is not a domain`,
			},
		},
		"removed variables": {
			vars: map[string]string{
				"APP_POSTCONFIRMATION_ENABLED":     "true",
				"APP_POLICY_PATH":                  "./policy.rego",
				"APP_DEBUG_ENABLED":                "false",
				"APP_DEBUG_DATA_PATH":              "fixtures/debug-data.json",
				"APP_EMAIL_VERIFICATION_WHITELIST": "example.com",
			},
			want: []string{
				"APP_POLICY_PATH was removed in v1: use APP_PRESIGNUP_POLICY_PATH",
				"APP_DEBUG_ENABLED was removed in v1: use APP_LOG_LEVEL=debug",
				"APP_DEBUG_DATA_PATH was removed in v1",
				"APP_EMAIL_VERIFICATION_WHITELIST was removed in v1: use APP_EMAIL_VERIFICATION_ALLOWLIST",
			},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cfg, err := load(tt.vars)
			if err == nil {
				t.Fatalf("Load() = %+v, want an error", cfg)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error does not mention %q:\n%v", w, err)
				}
			}
		})
	}
}

func TestSecureURL(t *testing.T) {
	for in, want := range map[string]bool{
		"https://api.sendgrid.com":    true,
		"https://api.eu.sendgrid.com": true,
		"http://127.0.0.1:8080":       true,
		"http://localhost:8080":       true,
		"http://[::1]:8080":           true,
		"http://api.sendgrid.com":     false,
		"http://10.0.0.1":             false,
		"api.sendgrid.com":            false,
		"https://":                    false,
		"ftp://api.sendgrid.com":      false,
	} {
		if got := secureURL(in); got != want {
			t.Errorf("secureURL(%q) = %v, want %v", in, got, want)
		}
	}
}

// Password rotation is off by default, so the hook needs no other setting.
func TestLoad_PreAuthenticationDefaults(t *testing.T) {
	cfg, err := load(map[string]string{"APP_PREAUTHENTICATION_ENABLED": "true"})
	if err != nil {
		t.Fatal(err)
	}
	if want := (PreAuthentication{Enabled: true}); !reflect.DeepEqual(cfg.PreAuthentication, want) {
		t.Errorf("pre authentication = %+v, want %+v", cfg.PreAuthentication, want)
	}
}

// Turning password rotation off doesn't depend on its other settings, such
// as a cutoff that would otherwise be rejected.
func TestLoad_PasswordRotationSettingsAreIgnoredWhenOff(t *testing.T) {
	cfg, err := load(map[string]string{
		"APP_PREAUTHENTICATION_ENABLED":                   "true",
		"APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED": "false",
		"APP_PREAUTHENTICATION_ROTATE_BEFORE":             "2999-01-01T00:00:00Z",
	})
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	if cfg.PreAuthentication.PasswordRotation.Enabled {
		t.Error("password rotation should be off")
	}
}

// The cutoff only has to have passed when the function starts.
func TestLoad_CutoffIsComparedWithTheCurrentTime(t *testing.T) {
	vars := map[string]string{
		"APP_PREAUTHENTICATION_ENABLED":                   "true",
		"APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED": "true",
		"APP_PREAUTHENTICATION_ROTATE_BEFORE":             "2030-01-01T00:00:00Z",
		"APP_PREAUTHENTICATION_ROTATION_TABLE":            "rotations",
	}
	t.Cleanup(func() { now = time.Now })

	now = func() time.Time { return time.Date(2029, 12, 31, 0, 0, 0, 0, time.UTC) }
	if _, err := load(vars); err == nil {
		t.Error("expected an error for a cutoff in the future")
	}
	now = func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }
	if _, err := load(vars); err != nil {
		t.Errorf("Load() = %v, want the cutoff accepted once it has passed", err)
	}
}

// An empty removed variable, as Terraform writes for an unset value, is not
// an error.
func TestLoad_EmptyRemovedVariableIsIgnored(t *testing.T) {
	if _, err := load(map[string]string{"APP_POSTCONFIRMATION_ENABLED": "true", "APP_POLICY_PATH": ""}); err != nil {
		t.Errorf("Load() = %v", err)
	}
}
