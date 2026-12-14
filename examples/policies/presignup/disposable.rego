package cognito_hook_presignup

# Denies self sign-up with an address at a disposable email service, using
# input.emailDomain: the hook's built-in list of disposable email domains,
# extended by APP_DISPOSABLE_EMAIL_DOMAINS and
# APP_DISPOSABLE_EMAIL_DOMAINS_PATH. Users that an administrator creates or
# that sign in through a federated identity provider are allowed. To let a
# listed domain through, add a condition to the rule.
#
# input.emailDomain is missing when the user has no address that can be
# parsed. Comparing with "== true" lets those sign-ups through.

import rego.v1

result := {"actions": actions}

actions contains "signup.allow"

actions contains {
	"action": "signup.deny",
	"reason": "Disposable email addresses can't be used to sign up.",
} if {
	input.trigger == "PreSignUp_SignUp"
	input.emailDomain.disposable == true
}
