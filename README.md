# cognito-hooks-go

An AWS Lambda function for
[Amazon Cognito user pool triggers](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html)
that makes each decision with a
[Rego](https://www.openpolicyagent.org/docs/policy-language) policy you write.

## Features

- Change who may sign up by editing a policy, not code
- Allow, deny or auto-confirm sign-ups by email domain, client or attribute
- Flag disposable addresses from a built-in list of about 11,000 domains
- Optionally reject undeliverable addresses with SendGrid validation
- Run passwordless-only user pools by replacing passwords with random ones
- Rotate passwords set before a cutoff so exposed passwords stop working
- Fails closed: a broken sign-up policy rejects sign-ups
- Logs mask email addresses

## How it works

One binary serves every hook. Cognito calls the function with a trigger
event, the function routes it to the hook for its trigger source, the hook
evaluates your policy and carries out the actions it returns.

| Hook                                           | What it does                                                                                           |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| [PreSignUp](docs/presignup.md)                 | Allows or denies each sign-up and sets Cognito's auto-confirm and auto-verify flags.                   |
| [PostConfirmation](docs/postconfirmation.md)   | Replaces the password of a user who confirms their sign-up or resets their password with a random one. |
| [PreAuthentication](docs/preauthentication.md) | At sign-in, replaces a password the hooks haven't replaced since a cutoff. Off until enabled.          |

A PreSignUp policy that only allows `example.com` addresses:

```rego
package cognito_hook_presignup

import rego.v1

result := {"actions": actions}

actions contains "signup.allow"

# a denial wins over the allow
actions contains {"action": "signup.deny", "reason": "Sign-up is limited to example.com addresses."} if {
    not endswith(input.userAttributes.email, "@example.com")
}
```

A denial's reason is shown to the user. See [policies](docs/policies.md) for
writing and testing policies, and [`examples/policies`](examples/policies)
for tested examples.

## Usage

### With Terraform

The
[terraform-aws-cognito-hooks](https://github.com/cruxstack/terraform-aws-cognito-hooks)
module builds and deploys the function. It needs Docker on the machine that
runs Terraform.

```hcl
module "cognito_hooks" {
  source = "github.com/cruxstack/terraform-aws-cognito-hooks?ref=v2.x.x"

  presignup_hook_enabled        = true
  presignup_hook_policy_content = file("${path.module}/presignup.rego")
}
```

### By hand

1. Download `bootstrap_linux_arm64.zip` (or `amd64`) from the
   [latest release](https://github.com/cruxstack/cognito-hooks-go/releases/latest).
2. Add your policy to the zip: `zip bootstrap_linux_arm64.zip presignup.rego`.
   Or build and zip from source in one step with
   `make package PRESIGNUP_POLICY=presignup.rego`, which writes
   `dist/lambda.zip`.
3. Create a Lambda function with the `provided.al2023` runtime, the matching
   architecture, handler `bootstrap`, and a 5 second timeout. PostConfirmation
   and password rotation need
   [IAM permissions](docs/configuration.md#iam-permissions), and password
   rotation needs a DynamoDB
   [rotation table](docs/preauthentication.md#rotation-records).
4. Set the environment variables:

   ```sh
   APP_PRESIGNUP_ENABLED=true
   APP_PRESIGNUP_POLICY_PATH=presignup.rego
   ```

5. Allow `cognito-idp.amazonaws.com` to invoke the function, and set it as
   the user pool's `PreSignUp` (or `PostConfirmation`, or
   `PreAuthentication`) trigger.

## Configuration

Environment variables, checked at startup. Booleans are `true` or `false`;
lists are comma-separated. At least one hook must be enabled. See
[configuration](docs/configuration.md) for details, packaging and IAM.

| Variable                                          | Description                                                                                 | Default                    |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------- | -------------------------- |
| `APP_PRESIGNUP_ENABLED`                           | Handle `PreSignUp_*` events.                                                                | `false`                    |
| `APP_PRESIGNUP_POLICY_PATH`                       | Path to the PreSignUp policy.                                                               | required when enabled      |
| `APP_POSTCONFIRMATION_ENABLED`                    | Handle `PostConfirmation_*` events.                                                         | `false`                    |
| `APP_POSTCONFIRMATION_POLICY_PATH`                | Path to the PostConfirmation policy. Without one, every native user's password is replaced. | unset                      |
| `APP_POSTCONFIRMATION_ROTATION_TABLE`             | DynamoDB table to record each replacement in, for password rotation.                        | unset                      |
| `APP_PREAUTHENTICATION_ENABLED`                   | Handle `PreAuthentication_*` events.                                                        | `false`                    |
| `APP_PREAUTHENTICATION_POLICY_PATH`               | Path to the PreAuthentication policy.                                                       | unset                      |
| `APP_PREAUTHENTICATION_PASSWORD_ROTATION_ENABLED` | Turn on password rotation.                                                                  | `false`                    |
| `APP_PREAUTHENTICATION_ROTATE_BEFORE`             | Rotation cutoff, an RFC 3339 timestamp in the past.                                         | required with rotation     |
| `APP_PREAUTHENTICATION_ROTATION_TABLE`            | DynamoDB table of rotation records, partition key `sub` (string).                           | required with rotation     |
| `APP_DISPOSABLE_EMAIL_DOMAINS`                    | Extra domains to treat as disposable.                                                       | unset                      |
| `APP_DISPOSABLE_EMAIL_DOMAINS_PATH`               | File of extra disposable domains, one per line.                                             | unset                      |
| `APP_EMAIL_VERIFICATION_ENABLED`                  | Verify the address with SendGrid before the PreSignUp policy runs.                          | `false`                    |
| `APP_EMAIL_VERIFICATION_FOR_TRIGGER_SOURCES`      | PreSignUp trigger sources to verify for.                                                    | `PreSignUp_SignUp`         |
| `APP_EMAIL_VERIFICATION_ALLOWLIST`                | Domains treated as valid without calling SendGrid.                                          | unset                      |
| `APP_SENDGRID_API_HOST`                           | SendGrid API host, an `https` URL.                                                          | `https://api.sendgrid.com` |
| `APP_SENDGRID_EMAIL_VERIFICATION_API_KEY`         | API key with Email Address Validation access.                                               | required with verification |
| `APP_LOG_LEVEL`                                   | `debug`, `info`, `warn` or `error`.                                                         | `info`                     |

## Documentation

| Document                                       | Covers                                                         |
| ---------------------------------------------- | -------------------------------------------------------------- |
| [PreSignUp](docs/presignup.md)                 | The PreSignUp hook, its policy and email verification.         |
| [PostConfirmation](docs/postconfirmation.md)   | The PostConfirmation hook, its requirements and its policy.    |
| [PreAuthentication](docs/preauthentication.md) | The PreAuthentication hook, its policy and password rotation.  |
| [Policies](docs/policies.md)                   | Writing and testing policies.                                  |
| [Configuration](docs/configuration.md)         | Environment variables, packaging, IAM and Lambda settings.     |
| [Architecture](docs/architecture.md)           | Packages, the request flow, failure handling and adding hooks. |
| [Upgrading to v1](docs/upgrading-to-v1.md)     | Breaking changes from v0.                                      |

## Development

You need Go (the version in `go.mod`) and `make`. Every test runs offline,
and a [dev container](.devcontainer/devcontainer.json) is included.

```sh
make help           # list targets
make check          # lint, test and vulnerability check, as CI runs them
make test-e2e       # end-to-end tests through the real wiring
make test-policies  # example policies and their Rego unit tests
make build          # dist/bootstrap for arm64; GOARCH=amd64 for x86_64
```

Evaluate a policy against sample events, with no AWS access:

```sh
go run ./cmd/devtool eval \
  -presignup-policy examples/policies/presignup/domains.rego \
  -events examples/events/presignup.json
```

Run the sample events through the whole function with the settings in
`.env`. Passwords aren't changed unless you pass `-live` to
`go run ./cmd/devtool run`:

```sh
cp .env.example .env
make run
```

Pull request titles follow
[Conventional Commits](https://www.conventionalcommits.org/). Each merge to
`main` is tagged and released, with `bootstrap_linux_arm64.zip`,
`bootstrap_linux_amd64.zip` and `checksums.txt`. A breaking change to
configuration or the policy contract also needs a change to the Terraform
module and the upgrade guide.

## License

Apache-2.0. See [LICENSE](LICENSE).
