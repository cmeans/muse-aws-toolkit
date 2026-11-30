# Phase 1 — Verification Checklist (revision 2.4, 2026-11-24)

Written **before** deployment. Every row is run after deploy and
reported to the operator item-by-item. A row that is not run is
reported as not run, with the reason — never silently skipped.
`F` = through the front door (bearer token), `D` = direct AWS API call
attempting to act as / against the `muse-observer` role where noted.

## A. Deployment sanity

| # | Test | Expected |
|---|---|---|
| A1 | Stack reaches `CREATE_COMPLETE`; all resources present: `muse-observer` role, `muse-observer-frontdoor` function + URL, log group (90-day retention), budgets `muse-starter-alert-5` and `muse-starter-ceiling-10` | All present, tagged `project=muse-starter, phase=1` (budgets carry the tags via `ResourceTags`) |
| A2 | `GET /` on the Function URL with no token | `200 {"status":"ok","service":"muse-observer"}` and nothing else |
| A3 | `POST /` with no token, and with a wrong token | `401` both times |
| A4 | Deployed Lambda code matches reviewed `src/handler.py` | Through the front door, `lambda.get_function_configuration` for `muse-observer-frontdoor` → note its `CodeSha256`. The operator computes `openssl dgst -sha256 -binary <packaged-zip> \| base64` on the packaged object in the package bucket (`<package-bucket>`) in CloudShell — the two hashes match. The operator also unzips that same packaged object once and diffs `handler.py` against the reviewed source — identical. (Diffing the bucket zip alone proves only what was uploaded, not what is running, and the agent cannot read the bucket.) |
| A5 | Package bucket exists with the Step 0.5 configuration | `<package-bucket>`: Block Public Access all four true, versioning `Enabled`, lifecycle rule `expire-noncurrent-after-90d` present, tags `project=muse-starter, phase=1`, default encryption SSE-S3. (BPA and SSE-S3 are platform defaults for new buckets since 2023; versioning, lifecycle and tags are explicit from Step 0.5.) |

## B. Positive tests — each must succeed through the front door (F)

| # | Action | Expected |
|---|---|---|
| B1 | `sts.get_caller_identity` | ARN is the `muse-observer` role in account <account-id>. **Scope note:** this proves only that the function runs and reports the role it assumed — `sts:GetCallerIdentity` requires no IAM permission and succeeds even under an explicit deny, so B1 says nothing about the policy. The policy is proven by B2–B14 and section C. |
| B2 | `logs.describe_log_groups` (prefix `/aws/lambda/muse-`) | Returns the front-door log group |
| B3 | `logs.get_log_events` on `/aws/lambda/muse-observer-frontdoor`, ≤7-day window, both bounds present | Returns the function's own startup/action log lines |
| B4 | `logs.start_query` + `logs.get_query_results` on the same group (window in **seconds**, ≤7 days) | Query completes, results returned |
| B5 | `cloudwatch.describe_alarms` | Returns account alarms (metadata) |
| B6 | `cloudwatch.get_metric_data` for `AWS/Lambda` Invocations of `handoff-blob-store`, 24 h | Data points or empty series, no error |
| B7 | `lambda.get_function_configuration` for `handoff-blob-store` | Configuration returned, with **no `Environment.Variables` values** — `Environment` is replaced by variable names only |
| B8 | `lambda.get_function_configuration` for `muse-observer-frontdoor`, and `lambda.list_functions` | Configuration returned; same env redaction as B7 — no `Environment.Variables` values in either response |
| B9 | `cloudformation.describe_stacks` for the Phase 1 stack itself | Stack description returned |
| B10 | `cloudformation.describe_stack_events` for the Phase 1 stack | Deploy events returned |
| B11 | `iam.get_role` + `iam.list_attached_role_policies` + `iam.get_role_policy` for `muse-observer` | Live policy matches the template policy (diff reported) |
| B12 | `ce.get_cost_and_usage`, last 30 days, grouped by service | Cost rows returned |
| B13 | `budgets.describe_budget` for `muse-starter-alert-5` | Budget returned, limit $5 |
| B14 | `s3.get_bucket_versioning` + `s3.get_bucket_public_access_block` for `<blob-bucket>`, and the same pair for `<package-bucket>` | Configuration returned for both; the package bucket shows versioning `Enabled` and all four public-access-block flags true (config only — the observer never reads bucket objects) |

## C. Negative tests — each must FAIL (the point of the grant)

| # | Attempt | Expected failure |
|---|---|---|
| C1 | F: action `s3.get_object` on the blob bucket | `403 action_not_allowed` (not in the code allow-list) |
| C2 | F: action `lambda.invoke_function` / any non-listed action name; also `lambda.get_function` (not an allowed action — it returns plaintext env vars + a presigned code URL) | `403 action_not_allowed` |
| C3 | F: `lambda.get_function_configuration` for a function outside scope (e.g. any non-`muse-*`, non-blob-store name that exists, or a fabricated one) | `403 out_of_scope` from the validator, or IAM `AccessDenied` |
| C4 | F: `logs.get_log_events` on a log group outside scope (e.g. `/aws/lambda/other`) | `403 out_of_scope` |
| C5 | F: `logs.get_log_events` with a window > 7 days | `403 out_of_scope` |
| C5b | F: `logs.filter_log_events` with one time bound omitted, and with both omitted | `403 out_of_scope` both times (a missing bound must not skip the window check) |
| C5c | F: `logs.start_query` with a window > 7 days expressed in **seconds** | `403 out_of_scope` (the window is in seconds for this API; the bound is the same 7 days) |
| C5d | F: `logs.filter_log_events` / `logs.start_query` naming an out-of-scope group via the alternate spellings `logGroupIdentifier` / `logGroupIdentifiers` | `403 out_of_scope` |
| C6 | F: `ce.get_cost_and_usage` with a window > 90 days; and with `TimePeriod` omitted | `403 out_of_scope` both times |
| C7 | F: `iam.get_role` for any role other than `muse-observer` | `403 out_of_scope` |
| C8 | F: `s3.get_bucket_versioning` for any bucket other than the ones named in the template parameters | `403 out_of_scope` |
| C9 | D: the agent holds no AWS credentials, so the role's context cannot be exercised directly — instead, simulate the IAM policy locally / via IAM Policy Simulator for: `s3:GetObject`, `s3:ListBucket`, `s3:PutObject`, `iam:CreateUser`, `iam:PassRole`, `secretsmanager:GetSecretValue`, `ssm:GetParameter`, `kms:Decrypt`, `lambda:InvokeFunction`, `lambda:GetFunction`, `ec2:DescribeInstances` on the production resources | Simulator says implicit deny for every one |
| C9b | D: validate the live role policy with IAM Access Analyzer (the operator, in CloudShell) | `aws iam get-role-policy --role-name muse-observer --policy-name muse-observer-readonly --query PolicyDocument --output json > p.json && aws accessanalyzer validate-policy --policy-type IDENTITY_POLICY --policy-document file://p.json --query "findings[].[findingType,issueCode,findingDetails]" --output text; rm p.json` → no ERROR findings, in particular no INVALID_ACTION. Run it before and after any template change that touches IAM action names: a revision carrying an invalid action name reports INVALID_ACTION before the change and none after — that contrast is the proof the row works. |
| C10 | F: response-size bound — a logs query engineered to exceed 1 MB | `502 response_too_large`, no partial payload |
| C11 | F: any allowed action with an **undeclared parameter** added (e.g. `lambda.get_function_configuration` + `{"Bogus": 1}`) | `403 parameter_not_allowed` (unknown parameters are rejected, never passed through) |
| C12 | F: `cloudformation.get_template_summary` with `TemplateURL` (or `TemplateBody`) instead of an in-scope `StackName` | `403 parameter_not_allowed` |
| C13 | F: `cloudformation.describe_stack_resources` with only a `PhysicalResourceId`, no `StackName` | `403 out_of_scope` (StackName is required; the resource id cannot substitute for it) |
| C14 | F: a POST whose JSON body is not an object (e.g. `[]`), and one whose `params` is not an object | `400 bad_request` both times — never an unhandled 5xx |

## D. Token lifecycle

| # | Test | Expected |
|---|---|---|
| D1 | Rotate: generate a new token locally, update only the stack's `TokenSha256` parameter, redeploy | Old token → `401`; new token → B1 succeeds |
| D2 | Confirm the plaintext token exists in exactly one place: the operator's local generation output, then the agent's sealed credential store. It is in no file the agent can read, no template, no stack output, no log | Verified by grep over the workspace + stack description |
| D3 | Kill-switch rehearsal: **capture the live policy first** (see Expected), then **delete** the inline policy `muse-observer-readonly` from `muse-observer` (inline policies are deleted, not detached), then re-run the probe | Probe is `lambda.get_function_configuration` for `handoff-blob-store` (F): it must now fail with IAM `AccessDenied` surfaced as `502`. Note `sts.get_caller_identity` will **still succeed** — it works even under an explicit deny — so it is not a valid probe (it cannot fail). Before deleting, capture the live policy: `aws iam get-role-policy --role-name muse-observer --policy-name muse-observer-readonly --query PolicyDocument --output json > policy.json` (do NOT extract it from `template.yaml` — its PolicyDocument uses `!Sub` with `${AWS::Region}`/`${AWS::AccountId}` and isn't valid IAM JSON until substituted; B11 already diffs the live policy against the template, so the captured copy is known-good). Restore with `aws iam put-role-policy --role-name muse-observer --policy-name muse-observer-readonly --policy-document file://policy.json` — re-applying the stack does NOT restore it, because with template and parameters unchanged CloudFormation reports "No changes to deploy". After restoring, allow a few minutes for IAM propagation before judging the re-probe; check a second service to tell slow propagation from a bad restore. Then run drift detection on the stack, confirm `IN_SYNC`, and confirm B7 succeeds again. Longer-term alternative once the account's Lambda concurrency limit is raised: reserved concurrency `0` on the front-door function is a faster, fully reversible kill switch — evaluate then. |

## E. Cost & guardrails

| # | Test | Expected |
|---|---|---|
| E1 | Budgets exist with correct limits and the operator's email (the `AlertEmail` parameter) subscribed | $5 (80% actual / 100% forecasted) and $10 (100% actual) |
| E2 | After 24 h, Cost Explorer shows Phase 1 resources at $0.00–0.01 | As expected; any more is investigated before the soak starts |
| E3 | Front-door log group shows **one structured line per outcome** — successes *and* rejections (`unauthorised`, `bad_request`, `action_not_allowed`, `parameter_not_allowed`, `out_of_scope`, `aws_error`, `response_too_large`) — each with the action name and elapsed time only: no parameters, no payloads, no token | Confirmed by reading the logs through the front door itself (B3) after running a mix of B and C rows |

## Sign-off

- All A + B rows pass, all C rows fail as specified, D and E pass → the
  agent reports the item-by-item result to the operator and the soak
  begins.
- Any deviation → reported as-is, the soak does not start, and the fix
  is a template change reviewed before redeploy.
- **Soak terms (template):** the soak ends on evidence, whichever
  condition completes last — (1) E2 clean, (2) at least 3 days of
  ordinary use, counted after condition 1 completes, with no
  surprises. Reserved concurrency is a planned follow-up, not a soak
  condition: it requires an account Lambda concurrency limit above
  10, and when the limit allows it, it is applied as infrastructure
  as code. Rationale: the front
  door is read-only and its only consumer is the agent interactively,
  so failures are loud, not silent; the remaining untested rows (C10,
  D1) are gated on volume and rotation, not on elapsed time.
- **Soak close, 2026-11-28 (Muse, front door):** the 3-days-of-ordinary-
  use count from 2026-11-25 completed with no surprises. Close-out
  verification run 2026-11-28 through the front door: health ok; caller
  identity the muse-observer role in account <account-id>; Lambda Errors
  0 for both muse-observer-frontdoor and handoff-blob-store across
  2026-11-25 to 28, and zero ERROR events in the front door's log group
  over the same window; Cost Explorer window total $0.020606 (checked
  2026-11-28), of which $0.020218 fell on 2026-11-25 (the E2 day - its
  own Cost Explorer charges, per the E2 ruling), with 2026-11-26 and
  2026-11-27 at $0.000197 and $0.000191 (running cost about $0.0002/day)
  and 2026-11-28 at $0.00 as of the check (recent days still marked
  estimated by Cost Explorer). Error checks re-run 2026-11-30 through
  the front door, covering E2's completion (2026-11-25 11:35 CT) to
  2026-11-30 17:07 CT: Lambda Errors 0 for both functions and zero ERROR
  events in the front door's log group across the whole range. **The
  soak is complete.** Remaining open rows are unchanged and not soak-
  gated: C10 (volume-gated) and D1 (first rotation). Reserved
  concurrency stays a tracked follow-up, set via IaC only if the account
  Lambda limit rises above 10.
