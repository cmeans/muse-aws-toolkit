#!/usr/bin/env python3
"""Local tests for src/handler.py (revision 2.4 draft) with boto3 stubbed out.

Run: python3 test_handler.py
Covers the original cases plus every fail-open case from the claude.ai
review of 2026-11-23 (§2): copy-validation clamp, per-API time units,
missing-bound windows, alternate parameter names, unknown parameters,
missing required parameters, and non-object bodies.
"""
import hashlib
import importlib.util
import json
import os
import sys
import types
from datetime import datetime

TOKEN = "test-token-0123456789"
os.environ["TOKEN_SHA256"] = hashlib.sha256(TOKEN.encode()).hexdigest()
os.environ["OBSERVER_ALLOWED_BUCKETS"] = "blob-bucket,state-bucket,pkg-bucket"

CALLS = {}


class FakeClient:
    def __init__(self, service):
        self.service = service

    def __getattr__(self, method):
        def call(**params):
            CALLS[(self.service, method)] = params
            if (self.service, method) == ("sts", "get_caller_identity"):
                return {"Account": "123456789012",
                        "Arn": "arn:aws:sts::123456789012:assumed-role/muse-observer/x"}
            if (self.service, method) == ("logs", "get_log_events"):
                return {"events": [{"message": "x" * 2_000_000}]}
            if (self.service, method) == ("lambda", "get_function_configuration"):
                return {"FunctionName": params.get("FunctionName"),
                        "Environment": {"Variables": {"TOKEN_SHA256": "deadbeef-secret",
                                                      "PLAIN": "hunter2"}}}
            if (self.service, method) == ("lambda", "list_functions"):
                return {"Functions": [{"FunctionName": "muse-x",
                                       "Environment": {"Variables": {"SECRET": "hunter2"}}}]}
            if (self.service, method) == ("lambda", "list_versions_by_function"):
                return {"Versions": [{"FunctionName": "muse-x", "Version": "1",
                                      "Environment": {"Variables": {"SECRET": "hunter2"}}}]}
            return {"ok": True}
        return call


boto3 = types.ModuleType("boto3")
boto3.client = lambda service, config=None: FakeClient(service)
botocore = types.ModuleType("botocore")
botocore_config = types.ModuleType("botocore.config")


class _Config:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


botocore_config.Config = _Config
sys.modules.update({"boto3": boto3, "botocore": botocore,
                    "botocore.config": botocore_config})

spec = importlib.util.spec_from_file_location(
    "handler", os.path.join(os.path.dirname(__file__), "src", "handler.py"))
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)

FAILED = []


def event(method="POST", body=None, token=TOKEN, raw_body=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return {"requestContext": {"http": {"method": method}},
            "headers": headers,
            "body": raw_body if raw_body is not None
            else (json.dumps(body) if body is not None else None)}


def check(name, cond):
    print(("PASS" if cond else "FAIL"), name)
    if not cond:
        FAILED.append(name)


CTX = types.SimpleNamespace(
    invoked_function_arn="arn:aws:lambda:us-east-2:123456789012:function:muse-observer-frontdoor")


def call(body, ctx=CTX, **kw):
    return handler.handler(event(body=body, **kw), ctx)


LG = "/aws/lambda/muse-observer-frontdoor"

# --- basics -----------------------------------------------------------------
r = handler.handler(event("GET"), None)
check("GET liveness 200 ok", r["statusCode"] == 200 and "ok" in r["body"])
r = call({"action": "sts.get_caller_identity"}, token=None)
check("no token -> 401", r["statusCode"] == 401)
r = call({"action": "sts.get_caller_identity"}, token="wrong")
check("wrong token -> 401", r["statusCode"] == 401)
r = call({"action": "sts.get_caller_identity"})
check("happy path sts", r["statusCode"] == 200
      and json.loads(r["body"])["result"]["Account"] == "123456789012")

# --- allow-list ---------------------------------------------------------------
r = call({"action": "s3.get_object", "params": {"Bucket": "x", "Key": "y"}})
check("s3.get_object not an action -> 403", r["statusCode"] == 403
      and "action_not_allowed" in r["body"])
r = call({"action": "lambda.get_function", "params": {"FunctionName": "muse-observer-frontdoor"}})
check("lambda.get_function dropped -> 403 action_not_allowed",
      r["statusCode"] == 403 and "action_not_allowed" in r["body"])
r = call({"action": "lambda.get_function_configuration",
          "params": {"FunctionName": "handoff-blob-store", "Bogus": 1}})
check("unknown parameter -> 403 parameter_not_allowed",
      r["statusCode"] == 403 and "parameter_not_allowed" in r["body"])
r = call({"action": "sts.get_caller_identity", "params": {"Extra": 1}})
check("sts with any parameter -> 403 parameter_not_allowed",
      r["statusCode"] == 403 and "parameter_not_allowed" in r["body"])
r = call({"action": "cloudformation.get_template_summary",
          "params": {"TemplateURL": "https://example.com/t.yaml"}})
check("get_template_summary via TemplateURL -> 403 parameter_not_allowed",
      r["statusCode"] == 403 and "parameter_not_allowed" in r["body"])

# --- body shape ---------------------------------------------------------------
r = handler.handler(event(raw_body="[]"), None)
check("non-object body [] -> 400", r["statusCode"] == 400)
r = handler.handler(event(raw_body='{"action":"sts.get_caller_identity","params":[1]}'), None)
check("non-object params -> 400", r["statusCode"] == 400)
r = handler.handler(event(raw_body="{not json"), None)
check("invalid JSON -> 400", r["statusCode"] == 400)

# --- scope validators ----------------------------------------------------------
r = call({"action": "lambda.get_function_configuration", "params": {"FunctionName": "someone-elses"}})
check("out-of-scope function -> 403", r["statusCode"] == 403 and "out_of_scope" in r["body"])
r = call({"action": "lambda.get_function_configuration", "params": {"FunctionName": "handoff-blob-store"}})
check("in-scope function -> 200", r["statusCode"] == 200)
r = call({"action": "lambda.get_function_configuration", "params": {}})
check("missing FunctionName -> 403", r["statusCode"] == 403 and "out_of_scope" in r["body"])
r = call({"action": "iam.get_role", "params": {"RoleName": "other-admin"}})
check("other role -> 403", r["statusCode"] == 403)
r = call({"action": "iam.get_role", "params": {"RoleName": "muse-observer"}})
check("observer role -> 200", r["statusCode"] == 200)
r = call({"action": "iam.get_role_policy", "params": {"RoleName": "muse-observer"}})
check("get_role_policy missing PolicyName -> 403", r["statusCode"] == 403)
r = call({"action": "s3.get_bucket_versioning", "params": {"Bucket": "blob-bucket"}})
check("named bucket config -> 200", r["statusCode"] == 200)
r = call({"action": "s3.get_bucket_versioning", "params": {"Bucket": "pkg-bucket"}})
check("package bucket config -> 200", r["statusCode"] == 200)
r = call({"action": "s3.get_bucket_versioning", "params": {"Bucket": "any-other-bucket"}})
check("other bucket -> 403", r["statusCode"] == 403)
r = call({"action": "budgets.describe_budget",
          "params": {"AccountId": "123456789012", "BudgetName": "muse-starter-alert-5"}})
check("muse budget -> 200", r["statusCode"] == 200)
r = call({"action": "budgets.describe_budget",
          "params": {"AccountId": "123456789012", "BudgetName": "someone-elses-budget"}})
check("other budget -> 403", r["statusCode"] == 403)
r = call({"action": "cloudformation.describe_stack_resources",
          "params": {"PhysicalResourceId": "i-0123456789"}})
check("describe_stack_resources by PhysicalResourceId alone -> 403",
      r["statusCode"] == 403)

# --- log windows: milliseconds, both bounds required ----------------------------
r = call({"action": "logs.get_log_events",
          "params": {"logGroupName": LG, "logStreamName": "s",
                     "startTime": 0, "endTime": 8 * 24 * 3600 * 1000}})
check("log window > 7d (ms) -> 403", r["statusCode"] == 403)
r = call({"action": "logs.filter_log_events",
          "params": {"logGroupName": LG, "startTime": 0}})
check("filter_log_events missing endTime -> 403", r["statusCode"] == 403)
r = call({"action": "logs.filter_log_events",
          "params": {"logGroupName": LG}})
check("filter_log_events no window at all -> 403", r["statusCode"] == 403)
r = call({"action": "logs.get_log_events",
          "params": {"logGroupName": "/aws/lambda/other", "logStreamName": "s",
                     "startTime": 0, "endTime": 1000}})
check("out-of-scope log group -> 403", r["statusCode"] == 403)
r = call({"action": "logs.filter_log_events",
          "params": {"logGroupIdentifier": "/aws/lambda/other",
                     "startTime": 0, "endTime": 1000}})
check("logGroupIdentifier out-of-scope -> 403", r["statusCode"] == 403)
r = call({"action": "logs.filter_log_events",
          "params": {"logGroupIdentifier": LG, "startTime": 0, "endTime": 1000}})
check("logGroupIdentifier in-scope -> 200", r["statusCode"] == 200)
r = call({"action": "logs.describe_log_groups", "params": {"logGroupNamePrefix": "/aws/lambda/"}})
check("over-broad log group prefix -> 403", r["statusCode"] == 403)
r = call({"action": "logs.describe_log_groups", "params": {"logGroupNamePrefix": "/aws/lambda/muse-"}})
check("in-scope log group prefix -> 200", r["statusCode"] == 200)

# --- limit clamp reaches boto3 (the copy bug) -----------------------------------
CALLS.clear()
r = call({"action": "logs.filter_log_events",
          "params": {"logGroupName": LG, "startTime": 0, "endTime": 1000, "limit": 99999}})
sent = CALLS.get(("logs", "filter_log_events"), {})
check("limit 99999 clamped to 1000 in the dict boto3 received",
      r["statusCode"] == 200 and sent.get("limit") == 1000)

# --- start_query: seconds ---------------------------------------------------------
r = call({"action": "logs.start_query",
          "params": {"logGroupName": LG, "queryString": "fields @timestamp",
                     "startTime": 0, "endTime": 19 * 365 * 24 * 3600}})
check("start_query 19-year window (seconds) -> 403", r["statusCode"] == 403)
r = call({"action": "logs.start_query",
          "params": {"logGroupNames": [LG], "queryString": "fields @timestamp",
                     "startTime": 1000, "endTime": 1000 + 3600}})
check("start_query 1-hour window (seconds) -> 200", r["statusCode"] == 200)
r = call({"action": "logs.start_query",
          "params": {"logGroupIdentifiers": ["/aws/lambda/other"],
                     "queryString": "fields @timestamp",
                     "startTime": 1000, "endTime": 2000}})
check("start_query logGroupIdentifiers out-of-scope -> 403", r["statusCode"] == 403)

# --- cloudwatch: datetimes ---------------------------------------------------------
r = call({"action": "cloudwatch.get_metric_data",
          "params": {"MetricDataQueries": [], "StartTime": "2020-01-01T00:00:00Z",
                     "EndTime": "2026-01-01T00:00:00Z"}})
check("get_metric_data 6-year window -> 403", r["statusCode"] == 403)
CALLS.clear()
r = call({"action": "cloudwatch.get_metric_data",
          "params": {"MetricDataQueries": [], "StartTime": "2026-11-22T00:00:00Z",
                     "EndTime": "2026-11-23T00:00:00Z"}})
sent = CALLS.get(("cloudwatch", "get_metric_data"), {})
check("get_metric_data 24h -> 200, strings converted to datetime",
      r["statusCode"] == 200 and isinstance(sent.get("StartTime"), datetime))
r = call({"action": "cloudwatch.get_metric_statistics",
          "params": {"MetricName": "Invocations", "StartTime": "2026-11-22T00:00:00Z",
                     "EndTime": "2026-11-23T00:00:00Z", "Period": 3600,
                     "Statistics": ["Sum"]}})
check("get_metric_statistics missing Namespace -> 403", r["statusCode"] == 403)

# --- cost windows --------------------------------------------------------------------
r = call({"action": "ce.get_cost_and_usage",
          "params": {"TimePeriod": {"Start": "2026-01-01", "End": "2026-12-31"},
                     "Granularity": "MONTHLY", "Metrics": ["UnblendedCost"]}})
check("cost window > 90d -> 403", r["statusCode"] == 403)
r = call({"action": "ce.get_cost_and_usage",
          "params": {"Granularity": "MONTHLY", "Metrics": ["UnblendedCost"]}})
check("cost call missing TimePeriod -> 403", r["statusCode"] == 403)
r = call({"action": "ce.get_cost_and_usage",
          "params": {"TimePeriod": {"Start": "2026-11-01", "End": "2026-11-23"},
                     "Granularity": "DAILY", "Metrics": ["UnblendedCost"]}})
check("cost call in window -> 200", r["statusCode"] == 200)

# --- env-var redaction (rev 2.1, M1) -----------------------------------------------------
r = call({"action": "lambda.get_function_configuration", "params": {"FunctionName": "handoff-blob-store"}})
check("get_function_configuration redacts env values, keeps names",
      r["statusCode"] == 200 and "hunter2" not in r["body"] and "deadbeef-secret" not in r["body"]
      and "TOKEN_SHA256" in r["body"])
r = call({"action": "lambda.list_functions", "params": {}})
check("list_functions redacts env values", r["statusCode"] == 200 and "hunter2" not in r["body"])
r = call({"action": "lambda.list_versions_by_function", "params": {"FunctionName": "muse-observer-frontdoor"}})
check("list_versions_by_function redacts env values",
      r["statusCode"] == 200 and "hunter2" not in r["body"])

# --- nits (rev 2.1) -----------------------------------------------------------------------
r = call({"action": []})
check("non-string (list) action -> 400, not unhandled", r["statusCode"] == 400)
r = call({"action": "logs.get_log_events",
          "params": {"logGroupName": 5, "logStreamName": "s", "startTime": 0, "endTime": 1000}})
check("non-string logGroupName -> 400, not 502", r["statusCode"] == 400)
r = call({"action": "cloudwatch.describe_alarm_history", "params": {"StartDate": "2026-11-22T00:00:00Z"}})
check("describe_alarm_history with only one bound -> 403", r["statusCode"] == 403)
r = call({"action": "iam.get_policy", "params": {"PolicyArn": "arn:aws:iam::123456789012:policy/other-x"}})
check("get_policy non-muse policy -> 403", r["statusCode"] == 403)
r = call({"action": "iam.get_policy", "params": {"PolicyArn": "arn:aws:iam::999999999999:policy/muse-x"}})
check("get_policy muse policy in wrong account -> 403", r["statusCode"] == 403)
r = call({"action": "iam.get_policy", "params": {"PolicyArn": "arn:aws:iam::123456789012:policy/muse-x"}})
check("get_policy muse policy in account -> 200", r["statusCode"] == 200)

# --- rev 2.4: runtime-derived scope -------------------------------------------
# The account comes from the context ARN (123456789012 via CTX). With no
# context it cannot be derived and account-scoped checks fail closed;
# bucket scope follows OBSERVER_ALLOWED_BUCKETS exactly.
r = handler.handler(event(body={"action": "iam.get_policy",
                                "params": {"PolicyArn": "arn:aws:iam::123456789012:policy/muse-x"}}), None)
check("get_policy with no context (account underivable) -> 403", r["statusCode"] == 403)
r = handler.handler(event(body={"action": "budgets.describe_budget",
                                "params": {"AccountId": "123456789012",
                                           "BudgetName": "muse-starter-alert-5"}}), None)
check("budget with no context (account underivable) -> 403", r["statusCode"] == 403)
_saved_buckets = os.environ.pop("OBSERVER_ALLOWED_BUCKETS")
r = call({"action": "s3.get_bucket_versioning", "params": {"Bucket": "blob-bucket"}})
check("no buckets configured -> bucket action 403 (fail closed)", r["statusCode"] == 403)
os.environ["OBSERVER_ALLOWED_BUCKETS"] = "blob-bucket"
r = call({"action": "s3.get_bucket_versioning", "params": {"Bucket": "pkg-bucket"}})
check("bucket dropped from env -> 403", r["statusCode"] == 403)
r = call({"action": "s3.get_bucket_versioning", "params": {"Bucket": "blob-bucket"}})
check("bucket in env -> 200", r["statusCode"] == 200)
os.environ["OBSERVER_ALLOWED_BUCKETS"] = _saved_buckets

# --- response bound ----------------------------------------------------------------------
r = call({"action": "logs.get_log_events",
          "params": {"logGroupName": LG, "logStreamName": "s",
                     "startTime": 0, "endTime": 1000}})
check("oversized response -> 502 response_too_large",
      r["statusCode"] == 502 and "response_too_large" in r["body"])

# --- C14 explicit: empty-list and null params (rev 2.3) -------------------------
r = handler.handler(event(raw_body='{"action":"sts.get_caller_identity","params":[]}'), None)
check("params [] -> 400 (C14)", r["statusCode"] == 400)
r = handler.handler(event(raw_body='{"action":"sts.get_caller_identity","params":null}'), None)
check("params null -> 400", r["statusCode"] == 400)

# --- boto3 method names exist (rev 2.3a, claude.ai guard 1) ----------------------
# The stubbed tests above cannot catch a mapped boto3 method name that does
# not exist (the B14 bug: get_bucket_public_access_block). Probe in a fresh
# subprocess (no stub in sys.modules): parse ACTIONS out of handler.py with
# ast, build a real boto3 client per service with dummy credentials, and
# assert every mapped method exists. If boto3 is not installed in this
# environment the probe reports SKIP instead of failing; run this file with
# a boto3-bearing interpreter (e.g. a venv) for the check to be live.
import subprocess
_PROBE = r'''
import ast, sys
tree = ast.parse(open(sys.argv[1]).read())
actions = None
for node in ast.walk(tree):
    if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "ACTIONS" for t in node.targets):
        actions = node.value
pairs = set()
for key, val in zip(actions.keys, actions.values):
    pairs.add((ast.literal_eval(val.elts[0]), ast.literal_eval(val.elts[1])))
try:
    import boto3
except ImportError:
    print("SKIP"); sys.exit(3)
missing = []
for service, method in sorted(pairs):
    client = boto3.client(service, region_name="us-east-2",
                          aws_access_key_id="test", aws_secret_access_key="test")
    if not hasattr(client, method):
        missing.append(f"{service}.{method}")
print("MISSING:" + ",".join(missing) if missing else f"OK {len(pairs)} methods")
sys.exit(1 if missing else 0)
'''
_probe = subprocess.run(
    [sys.executable, "-c", _PROBE,
     os.path.join(os.path.dirname(__file__), "src", "handler.py")],
    capture_output=True, text=True)
_probe_skipped = _probe.returncode == 3
if _probe_skipped:
    print("SKIP boto3 method-name check (boto3 not installed here)")
else:
    check("every ACTIONS method exists on a real boto3 client",
          _probe.returncode == 0 and _probe.stdout.startswith("OK"))
    if _probe.returncode != 0:
        print("  probe output:", _probe.stdout.strip(), _probe.stderr.strip()[:300])

print()
_summary = 'ALL PASS' if not FAILED else 'FAILED: ' + ', '.join(FAILED)
if _probe_skipped:
    _summary += (' (boto3 method-name check SKIPPED — no boto3 in this'
                 ' interpreter; not a fully green run)')
print(_summary)
sys.exit(1 if FAILED else 0)
