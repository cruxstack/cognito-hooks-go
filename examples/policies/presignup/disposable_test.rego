package cognito_hook_presignup_test

# Unit tests for disposable.rego. Run them with:
#
#   opa test examples/policies/presignup/disposable.rego examples/policies/presignup/disposable_test.rego

import rego.v1

import data.cognito_hook_presignup as policy

sign_up(trigger, email_domain) := {
	"trigger": trigger,
	"userAttributes": {"email": "user@mailinator.com"},
	"emailDomain": email_domain,
}

mailinator := {"domain": "mailinator.com", "disposable": true, "match": "mailinator.com", "source": "builtin"}

# the reasons of the policy's denials
denials(result) := {a.reason | some a in result.actions; a.action == "signup.deny"}

test_disposable_domain_is_denied if {
	r := policy.result with input as sign_up("PreSignUp_SignUp", mailinator)
	denials(r) == {"Disposable email addresses can't be used to sign up."}
}

test_other_domain_is_allowed if {
	r := policy.result with input as sign_up("PreSignUp_SignUp", {"domain": "example.com", "disposable": false})
	"signup.allow" in r.actions
	count(denials(r)) == 0
}

test_excluded_domain_is_allowed if {
	excluded := {"domain": "mailinator.com", "disposable": false, "match": "mailinator.com", "source": "exclude"}
	r := policy.result with input as sign_up("PreSignUp_SignUp", excluded)
	count(denials(r)) == 0
}

test_missing_email_domain_is_allowed if {
	r := policy.result with input as {"trigger": "PreSignUp_SignUp", "userAttributes": {}}
	count(denials(r)) == 0
}

test_administrators_and_federated_users_are_allowed if {
	every trigger in {"PreSignUp_AdminCreateUser", "PreSignUp_ExternalProvider"} {
		r := policy.result with input as sign_up(trigger, mailinator)
		count(denials(r)) == 0
	}
}
