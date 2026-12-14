# PreSignUp hook

Cognito invokes the
[PreSignUp trigger](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-sign-up.html)
before it creates a user. The hook runs your policy, which allows or denies
the sign-up and can set Cognito's auto-confirm and auto-verify flags. The
policy is told whether the user's email domain is
[disposable](#disposable-email-domains). Optionally, the hook first checks
the address with SendGrid and gives the policy the result.

Enable it with `APP_PRESIGNUP_ENABLED=true` and a policy at
`APP_PRESIGNUP_POLICY_PATH`.

## Triggers

| Trigger source               | Sent when                                                   |
| ---------------------------- | ----------------------------------------------------------- |
| `PreSignUp_SignUp`           | A user signs up with `SignUp`.                              |
| `PreSignUp_AdminCreateUser`  | An administrator creates a user with `AdminCreateUser`.     |
| `PreSignUp_ExternalProvider` | A user signs in through a federated identity provider for the first time. |

## How it works

1. If the user has an `email` attribute, its domain is looked up in the
   [disposable email domain list](#disposable-email-domains).
2. If email verification is on for the trigger and the user has an `email`
   attribute, the address is verified (see [below](#email-verification)).
3. The policy evaluates the event and returns its actions.
4. On `signup.allow`, the hook returns Cognito's flags, set by the other
   actions. On `signup.deny`, it returns the policy's reason as an error, and
   Cognito rejects the sign-up.

## Policy input

```jsonc
{
  "trigger": "PreSignUp_SignUp",
  "userPoolId": "us-east-1_EXAMPLE",
  "region": "us-east-1",
  "userName": "8a1b2c3d-0000-4000-8000-000000000001",
  "callerContext": {
    "awsSdkVersion": "aws-sdk-unknown-unknown",
    "clientId": "1example23456789"
  },
  "userAttributes": { "email": "emma@example.com" },
  // the ValidationData the app passed to SignUp; {} when there is none
  "validationData": {},
  // the ClientMetadata the app passed to SignUp; {} when there is none
  "clientMetadata": { "locale": "en" },

  // set when the user has an email address that can be parsed
  "emailDomain": {
    "domain": "example.com", // lowercase, with international names in xn-- form
    "disposable": false,     // a disposable email service's domain
    "match": "...",          // the list entry that decided; omitted when none matched
    "source": "..."          // builtin, custom, or exclude; omitted when none matched
  },

  // set when verification ran and the address could be checked
  "emailVerification": {
    "provider": "sendgrid", // sendgrid or allowlist
    "valid": true,          // false only when the address is undeliverable
    "verdict": "Risky",     // Valid, Risky, or Invalid
    "score": 0.5,           // 0 to 1
    "disposable": true,     // a disposable email service's domain
    "role": false,          // a role address such as admin@ or support@
    "raw": "{...}"          // SendGrid's raw response as a JSON string
  }
}
```

## Policy result

The policy is read from `APP_PRESIGNUP_POLICY_PATH` and must define
`data.cognito_hook_presignup.result` as `{"actions": [...]}` (see
[actions](policies.md#actions)):

| Action         | Effect                                                          | Parameters          |
| -------------- | --------------------------------------------------------------- | ------------------- |
| `signup.allow` | Allows the sign-up.                                             |                     |
| `signup.deny`  | Denies the sign-up. Wins over `signup.allow`.                   | `reason` (optional) |
| `user.confirm` | Confirms the user without a code (Cognito's `autoConfirmUser`). |                     |
| `email.verify` | Marks the email address verified (`autoVerifyEmail`).           |                     |
| `phone.verify` | Marks the phone number verified (`autoVerifyPhone`).            |                     |

The result needs `signup.allow` or `signup.deny`; with neither, the
sign-up is rejected as a policy failure. When the sign-up is denied, the
other actions are ignored.

```jsonc
// allow, and confirm the user without a code
{ "actions": ["signup.allow", "user.confirm"] }

// deny
{ "actions": [{ "action": "signup.deny", "reason": "Sign-up is limited to example.com addresses." }] }
```

Because a denial wins, a policy can allow unconditionally and deny in
separate rules:

```rego
result := {"actions": actions}

actions contains "signup.allow"

actions contains {"action": "signup.deny", "reason": "Sign-up is limited to example.com addresses."} if {
	not endswith(input.userAttributes.email, "@example.com")
}
```

The reason is shown to the user. Cognito returns `PreSignUp failed with
error <reason>.` to the app, so write it for the user, and leave out
anything you wouldn't show them. Without a reason the user sees `sign-up is
not allowed`. When several denials match, the first one's reason is shown.

What Cognito does with the flags:

- It ignores them for `PreSignUp_AdminCreateUser`.
- It rejects the sign-up if an action asks it to verify an attribute the
  user doesn't have, such as `email.verify` without an `email` attribute.
- Auto-verifying skips the proof that the user owns the address or phone
  number. When `email` (or `phone_number`) is a sign-in alias and another
  user already has it, Cognito moves the alias to the new user and marks the
  other user's address unverified. Only auto-verify what something else has
  proved, and don't decide on `callerContext.clientId` alone: an app client
  ID isn't a secret unless the client has a client secret.

## Failure handling

The hook fails closed: when it can't make a decision, the sign-up is
rejected.

| Situation                                                     | Result                                              |
| ------------------------------------------------------------- | --------------------------------------------------- |
| The policy allows the sign-up                                 | the flags its actions set are returned              |
| The policy denies the sign-up                                 | rejected with the policy's reason                   |
| The policy fails or has no result                             | rejected with `the sign-up policy failed`; logged   |
| An unknown action or parameter, or no `signup.*` action       | rejected with `the sign-up policy failed`; logged   |
| SendGrid is unavailable or returns an error                   | logged; the policy runs without `emailVerification` |
| The policy doesn't compile or define its `result` rule        | the function doesn't start                          |
| A disposable domain entry is bad, or its file can't be read   | the function doesn't start                          |

A denial is returned to Cognito as an error, so the function's `Errors`
metric counts every denied sign-up. To alarm on failures rather than
denials, use CloudWatch Logs metric filters on the function's log group for
`{ $.msg = "sign-up rejected because the policy failed" }` and
`{ $.msg = "startup failed" }`.

## Disposable email domains

The hook looks up the domain of the user's address in a list of disposable
email domains, for every trigger, and gives the policy the result as
`emailDomain`. The lookup is offline and always on, and only reports: the
policy decides what to do with it, as
[`disposable.rego`](../examples/policies/presignup/disposable.rego) does.

- **Matching.** The domain is lowercased, a trailing dot removed, and an
  international name converted to its `xn--` form. It matches an entry
  equal to it or to one of its parents, so `mail.mailinator.com` matches
  `mailinator.com`. The longest matching entry decides, and an exclusion
  wins over the same domain in another list.
- **Adding domains.** List a few in `APP_DISPOSABLE_EMAIL_DOMAINS`; Lambda
  limits all of a function's environment variables to 4 KB. For more, put
  one per line in a file in the deployment package, named by
  `APP_DISPOSABLE_EMAIL_DOMAINS_PATH`; `#` starts a comment. Their `source`
  is `custom`.
- **Excluding domains.** List false positives in
  `APP_DISPOSABLE_EMAIL_DOMAINS_EXCLUDE`. They aren't disposable, and their
  `source` is `exclude`.
- **Entries** are domains such as `example.com`, without `@` or wildcards;
  an entry also matches its subdomains. A bad entry, or a file that can't
  be read, stops the function from starting.
- **The built-in list** is
  [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)
  (CC0, about 11,000 domains), embedded in the function. It doesn't update
  itself: a release carries the list it was built with, and the settings
  above add what it misses. Maintainers refresh it with `make
  update-disposable-domains`.

`emailVerification.disposable` is a separate signal: SendGrid's own
detection. It needs [email verification](#email-verification), a paid
SendGrid plan, and a call per sign-up, and is missing for the triggers that
aren't verified and when SendGrid is unavailable. `emailDomain.disposable`
comes from the lists above, for every sign-up with an address.
`APP_EMAIL_VERIFICATION_ALLOWLIST` only affects SendGrid.

## Email verification

With `APP_EMAIL_VERIFICATION_ENABLED=true`, the hook checks the user's
address with the
[SendGrid Email Address Validation API](https://www.twilio.com/docs/sendgrid/ui/managing-contacts/email-address-validation)
(it needs a SendGrid Email API Pro or Premier plan) before the policy runs:

- Only sign-ups whose trigger source is in
  `APP_EMAIL_VERIFICATION_FOR_TRIGGER_SOURCES` are verified;
  `PreSignUp_SignUp` by default. Administrators and identity providers
  usually vouch for their users' addresses.
- Addresses in a domain in `APP_EMAIL_VERIFICATION_ALLOWLIST` are treated as
  valid without calling SendGrid (`provider` is `allowlist`, `score` is 1).
  Domains match exactly; list subdomains separately.
- Each check has a 3 second timeout, because Cognito waits at most 5 seconds
  for the trigger. A timeout or an error from SendGrid is logged and the
  policy runs without `emailVerification`.

Verification only reports. The policy decides what to do with the result;
[`verification.rego`](../examples/policies/presignup/verification.rego)
denies undeliverable and disposable addresses, and lets sign-ups through
when SendGrid is unavailable.

## Examples

| Policy                                                                         | Shows                                                         |
| ------------------------------------------------------------------------------ | ------------------------------------------------------------- |
| [`allow.rego`](../examples/policies/presignup/allow.rego)                      | Allowing every sign-up: the smallest valid policy.            |
| [`domains.rego`](../examples/policies/presignup/domains.rego)                  | Limiting self sign-up to some email domains.                  |
| [`auto-confirm.rego`](../examples/policies/presignup/auto-confirm.rego)        | Auto-confirming a test app client's sign-ups, and the risks.  |
| [`verification.rego`](../examples/policies/presignup/verification.rego)        | Denying undeliverable and disposable addresses.               |
| [`disposable.rego`](../examples/policies/presignup/disposable.rego)            | Denying self sign-up at disposable email domains, offline.    |

See [policies](policies.md) for writing and testing policies.
