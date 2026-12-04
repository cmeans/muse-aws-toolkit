# muse-aws-toolkit

AWS tooling *for* a Muse personal AI agent — the cloud capabilities an
agent needs, deployed as least-privilege, fail-closed infrastructure as
code. This is not Muse hosted on AWS: Muse runs elsewhere and reaches
into AWS for specific capabilities. The agent holds no AWS credentials;
a human reviews and deploys every change. This toolkit is drafted
and maintained with AI assistance, and reviewed and deployed by the
operator.

## Phases

| Phase | What | Status |
|---|---|---|
| 1 — `phase1/` | **muse-observer**: a read-only observability front door. A bearer-token Lambda Function URL that lets the agent query its own AWS account (logs, metrics, costs, stack and role state) through a 41-action allow-list with scope and parameter validation. | At revision 2.4, deployed; soak completed 2026-11-28; see phase1/CHANGES.md |
| 2 | **Durable watches**: persistent checks that live in AWS rather than in the agent's memory | Approved 2026-12-04; design in review, not built |

## Principles

- **Least privilege, verified.** The observer role is read-only,
  scoped to its own and the blob-store resources, plus account-level
  metadata (metrics, alarms, costs, function/stack lists) — the full
  checklist in `phase1/CHECKLIST.md` proves it item by item, including
  negative tests that must fail.
- **Fail-closed.** Unknown actions, out-of-scope resources, bad
  parameters and malformed requests are rejected before touching AWS.
- **No secrets in AWS.** The front-door token reaches the stack only
  as its SHA-256 hash; the plaintext lives in the operator's password
  vault and as a sealed credential blob in the agent's own stores.
- **Budget alerts.** Account-wide budgets email the operator at a
  $5 alert threshold and a $10 ceiling threshold. They only alert —
  nothing stops spending. What actually caps a rogue-caller flood is
  per-function reserved concurrency (planned; requires an account
  Lambda concurrency limit above 10).
- **Human in the loop.** The agent authors and verifies; a reviewer
  checks every change; the operator deploys from CloudShell.

## Layout

- `phase1/` — the observer: CloudFormation template, handler,
  tests, checklist, and its history in `CHANGES.md`.
- Future phases get their own folder alongside it.

## Deploying Phase 1

You need exactly one thing before you start: an AWS account
([free to create](https://aws.amazon.com/free/)). Everything else
happens inside the walkthrough:

- The commands run in [AWS CloudShell](https://console.aws.amazon.com/cloudshell/)
  — a browser-based shell built into the AWS console. There is
  nothing to install or set up: sign in to the console, click the
  CloudShell icon, and you have a shell with the AWS CLI ready
  ([CloudShell getting started](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html)).
- Sign in as an IAM user with administrator access, not the root
  user: CloudShell needs administrator access (or the
  `AWSCloudShellFullAccess` policy) to open, and the deploy creates
  IAM roles ([CloudShell and IAM identities](https://docs.aws.amazon.com/cloudshell/latest/userguide/sec-auth-with-identities.html)).
- Have ready: an email address for the budget alerts (the deploy's
  `AlertEmail` parameter) and a password manager to keep the
  generated token in.
- The front-door token is **generated during the deploy** (step 1
  of the walkthrough) — you do not need one in advance. Only its
  SHA-256 hash is deployed; the plaintext goes in your password
  vault and is never written to a file the agent can read.

The full procedure — token generation, creating the package bucket,
and every parameter — is in `phase1/README.md` (Deploy, steps 0–4).
Nothing operator-specific is hardcoded: the handler derives the
account ID at runtime, and the bucket names are template parameters
(empty = out of scope), so the template deploys as-is in any account.

```bash
aws cloudformation package --template-file phase1/template.yaml \
  --s3-bucket <your-cfstate-bucket> --s3-prefix muse-observer-phase1 \
  --output-template-file packaged.yaml

aws cloudformation deploy --stack-name muse-observer-phase1 \
  --template-file packaged.yaml \
  --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM \
  --parameter-overrides TokenSha256=<sha256-of-your-token> AlertEmail=<your-alert-email> \
  --tags project=muse-starter phase=1
```

Then run `phase1/CHECKLIST.md` in full against the new stack before
using it. The checklist's sign-off section records the soak terms.
