# Phase 1 — Read-only observability front door

Phase 1 of the AWS scoped starter: a read-only observability front
door that lets an AI agent query its operator's AWS account (logs,
metrics, costs, stack and role state) without holding any AWS
credential. Callers present a bearer token; only its SHA-256 hash
lives in the stack, and the Lambda's execution role is read-only and
resource-scoped.

The front-door URL is a Lambda Function URL assigned at deploy time;
it is a live endpoint and is deliberately not recorded in this repo
(read it from the stack outputs — Deploy step 4).

Current revision: 2.4 — the template takes the three bucket names as
parameters (empty = out of scope) and requires `AlertEmail` with no
default; the handler derives the account ID from the Lambda runtime
context and reads its allowed bucket list from an env var, failing
closed when either is absent. No AWS account ID or bucket name is
hardcoded anywhere. See CHANGES.md for the history and, per revision,
what to re-verify.

## Files

- `template.yaml` — the CloudFormation template (hand-maintained; the
  handler exceeds the inline-code limit, so the code ships via
  `aws cloudformation package` — see Deploy)
- `src/handler.py` — the front-door Lambda source (the zip's root file, so
  the handler is `handler.handler`)
- `CHECKLIST.md` — pre-written verification checklist (positive + negative tests)
- `test_handler.py` — local unit tests for the handler (60 checks: auth,
  allow-list, fail-closed parameter rules, per-API time windows, bounds,
  runtime-derived scope)
- `CHANGES.md` — version history and, per revision, what to re-verify

## The handler's contract

41 actions are exposed. Every action declares the exact set of parameter
names it accepts; anything else is rejected `403 parameter_not_allowed`
before any AWS call. Scope-defining parameters are **required** — omitting
one is `403 out_of_scope`, never a skipped check. Validators return the
parameter dict that is actually passed to boto3, so clamps (e.g. `limit`
≤ 1000) genuinely apply. Time windows are enforced per API in that API's
own units: logs reads in milliseconds (both bounds required, ≤ 7 days),
`start_query` in seconds (≤ 7 days), CloudWatch timestamps parsed to
datetimes (≤ 31 days), Cost Explorer dates (≤ 90 days). Five actions have
no parameter cleaner — `sts.get_caller_identity`,
`cloudwatch.list_metrics`, `cloudwatch.describe_alarms`,
`lambda.list_functions`, `cloudformation.list_stacks` — because their
parameters carry no resource scope (they are list/metadata calls; the IAM
policy bounds what they can return). Every invocation logs exactly one
structured line with its outcome, including rejections.

**Environment-variable redaction:** FunctionConfiguration
shapes carry plaintext environment variables, and three actions return
them — `lambda.get_function_configuration` (top level),
`lambda.list_functions` (`Functions[*]`) and
`lambda.list_versions_by_function` (`Versions[*]`). IAM cannot filter
response fields, so the handler strips `Environment` from every such
response before replying, replacing it with the variable **names only**
(`Environment.VariableNames`), values dropped.

Deliberate exclusions:

- **`lambda.get_function` is not exposed and not granted**: what it
  alone adds over `get_function_configuration` is a presigned
  code-download URL. (The env-var concern originally cited is handled
  for the other actions by handler redaction — see above.)
  `get_function_configuration` covers the need.
- **`s3:ListBucket` is omitted**: it would permit listing the blob
  bucket's keys, breaking the blob store's by-label, no-list design.
  Bucket *configuration* reads cover the need.
- **Reserved concurrency** on the front door: planned; requires an
  account Lambda concurrency limit above 10. While the limit is 10,
  reserving any breaches the unreserved minimum of 10. When the limit
  rises, add it in the template (infrastructure as code, never by
  hand).

## Deploy (the operator, in CloudShell — the blob-store pattern)

**Before you start.** The only prerequisite is an AWS account
([free to create](https://aws.amazon.com/free/)) and an email
address for the budget alerts. Sign in as an IAM user with
administrator access, not the root user: CloudShell needs
administrator access (or the `AWSCloudShellFullAccess` policy) to
open, and the deploy creates IAM roles
([CloudShell and IAM identities](https://docs.aws.amazon.com/cloudshell/latest/userguide/sec-auth-with-identities.html)).
The commands below run in
[AWS CloudShell](https://console.aws.amazon.com/cloudshell/) — a
browser-based shell built into the AWS console, with nothing to
install ([CloudShell getting started](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html)).
The front-door token is generated in step 1 of the deploy itself,
so there is nothing to prepare in advance.

**Step 0 — get the files into CloudShell.** This phase lives in the
`muse-aws-toolkit` repo (`phase1/` folder): clone it, or `git pull`
if it is already there, and work from the folder containing
`template.yaml` and `src/handler.py`. (Uploading a zip of the folder
via **Actions > Upload file** also works.)

**Step 0.5 — create the package bucket (one time).** `aws cloudformation
package` needs its artifact bucket to exist before the first deploy.
Package artifacts go in a **dedicated** bucket, `<package-bucket>` —
not the bucket that holds Terraform state. (CloudFormation keeps stack
state itself; this bucket only holds deploy artifacts.)
Recommendation: create it with the CLI commands below, not a
bootstrap stack — it is a single one-time bucket, and a bootstrap stack
only earns its keep if more phases start packaging code.

```bash
B=<package-bucket>
aws s3api create-bucket --bucket $B --region us-east-2 \
  --create-bucket-configuration LocationConstraint=us-east-2
aws s3api put-public-access-block --bucket $B \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-versioning --bucket $B \
  --versioning-configuration Status=Enabled
aws s3api put-bucket-lifecycle-configuration --bucket $B \
  --lifecycle-configuration '{"Rules":[{"ID":"expire-noncurrent-after-90d","Status":"Enabled","Filter":{"Prefix":""},"NoncurrentVersionExpiration":{"NoncurrentDays":90}}]}'
aws s3api put-bucket-tagging --bucket $B \
  --tagging 'TagSet=[{Key=project,Value=muse-starter},{Key=phase,Value=1}]'
```

Which of these settings are explicit, and which are already defaults
(per AWS's announcements):

- **Default since April 2023:** all four Block Public Access settings
  are ON for new buckets, and ACLs are disabled (Object Ownership =
  Bucket owner enforced). The `put-public-access-block` call above is
  therefore redundant — it is kept anyway so the bucket's posture is
  explicit and self-documenting rather than inherited.
- **Default since January 5, 2023:** every new object is encrypted with
  SSE-S3 (AES-256) automatically; no command is needed and none is run.
- **Explicit (NOT defaults):** versioning, the lifecycle rule, and the
  tags — a new bucket has none of these, so Step 0.5 sets them.

```bash
# 1. Generate the token locally. Keep the plaintext safe; only the hash deploys.
read T D < <(python3 -c 'import secrets,hashlib;t=secrets.token_hex(32);print(t,hashlib.sha256(t.encode()).hexdigest())')
echo "$T" > /tmp/muse-observer-token.txt   # CloudShell /tmp clears when the session ends
chmod 600 /tmp/muse-observer-token.txt

# 2. Package: uploads the handler zip to the dedicated package bucket
#    (Step 0.5) under the muse-observer-phase1/ prefix and writes packaged.yaml.
#    (The prefix is free-form; muse-observer-phase1/ is the convention.)
aws cloudformation package \
  --template-file template.yaml \
  --s3-bucket <package-bucket> \
  --s3-prefix muse-observer-phase1 \
  --output-template-file packaged.yaml

# 3. Deploy the packaged template
#    (CAPABILITY_NAMED_IAM is required: the template names its IAM role.
#    Listing only CAPABILITY_IAM fails with
#    InsufficientCapabilitiesException.)
aws cloudformation deploy \
  --stack-name muse-observer-phase1 \
  --template-file packaged.yaml \
  --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM \
  --parameter-overrides TokenSha256=$D AlertEmail=<your-alert-email> BlobBucketName=<blob-bucket> TerraformStateBucketName=<state-bucket> PackageBucketName=<package-bucket> \
  --tags project=muse-starter phase=1

# 4. Get the front-door URL (non-secret)
aws cloudformation describe-stacks --stack-name muse-observer-phase1 \
  --query "Stacks[0].Outputs[?OutputKey=='FrontDoorUrl'].OutputValue" --output text
```

Then get the token out of CloudShell and clean up: use **Actions >
Download file** on `/tmp/muse-observer-token.txt`, save the plaintext
in the operator's password vault, then in CloudShell:

```bash
rm /tmp/muse-observer-token.txt
unset T D
```

The token plaintext lives in the operator's password vault and, sealed,
as a Credential Lockbox blob in the agent's own credential stores
(dual-store); the agent's helper fetches and decrypts it in memory at
call time (never into chat, never onto the agent's host as a file).
The agent runs `CHECKLIST.md` item-by-item and reports the result.
For an update deploy with no token rotation, skip Step 1: reuse the
stack's existing TokenSha256 parameter value instead of generating a
new token.

**Bucket note:** packaging uploads to the dedicated package bucket
(Step 0.5), not the state bucket — build artifacts do not mix into
the bucket that holds Terraform state.
**Do NOT delete packaged artifacts after a deploy.** Lambda does keep
its own copy of the code, so a running function is unaffected by
deleting its source object — but a failed stack *update* rolls back by
reapplying the previous template, whose Lambda `Code` points at the
previous packaged object. If that object is gone, the rollback's code
update fails and the stack can land in `UPDATE_ROLLBACK_FAILED`
(per AWS's rollback behaviour). Retention is handled by Step 0.5
instead: versioning is on, and the lifecycle rule expires only
noncurrent versions older than 90 days.

**Updating an existing stack (the parameterized template onto an
earlier stack).** Package as in Step 2, then deploy with a change set
so the parameter carry-over is visible before anything executes:

```bash
aws cloudformation deploy --stack-name muse-observer-phase1 \
  --template-file packaged.yaml \
  --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM \
  --parameter-overrides BlobBucketName=<blob-bucket> TerraformStateBucketName=<state-bucket> PackageBucketName=<package-bucket> \
  --no-execute-changeset
# Review the change set (deploy prints its ARN): TokenSha256 and
# AlertEmail must show as carried over (previous values); the three
# bucket parameters are the new values. Stop if it shows any
# replacement of the role, function or URL, or anything else
# unexpected.
aws cloudformation execute-change-set --change-set-name <change-set-arn-from-the-deploy-output>
```

TokenSha256 and AlertEmail are deliberately not overridden — an
update keeps their previous values, so the token (and its sealed
credential copy) is untouched and the front-door URL does not change.
Afterwards re-run the checklist rows CHANGES.md names for the new
revision; wait ~5 minutes after the update before re-running the
policy-sensitive rows (A5, B14, C8) — IAM propagation can make a
slow update look like a failure.

## Kill switch (any one suffices)

Delete the stack · delete the `muse-observer-readonly` inline policy from
the `muse-observer` role · redeploy with a random `TokenSha256`.

**Restoring after the inline-policy delete:** re-applying the stack does
NOT work — with template and parameters unchanged, CloudFormation reports
"No changes to deploy" and the deleted policy stays deleted. Restore it
directly instead, from a copy of the live policy captured BEFORE deleting
it. Do NOT extract `policy.json` from `template.yaml`: the template's
PolicyDocument uses `!Sub` with `${AWS::Region}`/`${AWS::AccountId}`, so
it isn't valid IAM JSON until those are substituted. B11 already diffs
the live policy against the template, so the captured copy is a
known-good one.

```bash
# BEFORE deleting the policy — capture the live policy:
aws iam get-role-policy --role-name muse-observer --policy-name muse-observer-readonly --query PolicyDocument --output json > policy.json

# … delete the policy, run the D3 probe, then restore from that file:
aws iam put-role-policy --role-name muse-observer \
  --policy-name muse-observer-readonly --policy-document file://policy.json
```

Then run stack drift detection and confirm `IN_SYNC`, and confirm
checklist B7 succeeds again.
