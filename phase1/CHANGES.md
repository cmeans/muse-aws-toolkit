# Phase 1 changes

## 2.4 — 2026-11-24 (pending review; not yet deployed)

Parameterization, so the toolkit deploys as-is in any account:

- The template takes the three bucket names as parameters
  (`BlobBucketName`, `TerraformStateBucketName`, `PackageBucketName`;
  empty = out of scope) and requires `AlertEmail` with no default.
- The handler derives the account ID from the Lambda runtime context
  and reads its allowed bucket list from an env var; both fail closed
  when absent. No account ID or bucket name is hardcoded.
- Tests: 60 checks, all passing, including fail-closed cases for a
  missing env var and an underivable account.

Deploy is an in-place stack update (see README, Deploy). Re-run
afterwards: A4, A5, B1, B11, B14, C8, C9b (after), and confirm the
budget alert subscriber is unchanged.

## 2.3a — 2026-11-24 (deployed)

- Three name fixes from the first checklist run: the bucket
  public-access-block boto3 method name, the bucket encryption IAM
  action name, and a params validation slip.
- Deployed by tearing down the 2.2 stack and creating fresh, so the
  final revision is proven end to end. Full checklist re-run:
  43 PASS, 1 PARTIAL, 3 NOT RUN, 0 FAIL.

## 2.2 — 2026-11-23 (deployed, superseded by 2.3a)

- Package artifacts moved to a dedicated artifacts bucket.
- First full checklist run: 37 PASS, 2 PARTIAL, 2 FAIL, 5 NOT RUN —
  the failures are what 2.3a fixed.
