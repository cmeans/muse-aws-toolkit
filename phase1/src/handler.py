"""muse-observer front door (revision 2.4 draft, 2026-11-24).

Read-only AWS observability proxy for Muse. Muse holds no AWS credential:
callers present a bearer token, only its SHA-256 hash lives here, and this
Lambda's execution role (muse-observer) is scoped read-only in IAM. This
handler is a second, independent layer, and it is FAIL-CLOSED:

  * every action has an explicit allow-list of parameter names — any other
    parameter is rejected, so alternate parameter spellings cannot bypass
    the scope checks;
  * scope-defining parameters are REQUIRED — omitting one is a rejection,
    not a skipped check;
  * each validator returns the cleaned parameter dict, and that dict — not
    the caller's original — is what is passed to boto3, so clamps apply;
  * time windows are checked in each API's own units (Logs get/filter use
    epoch milliseconds, Logs Insights start_query uses epoch seconds,
    CloudWatch uses datetimes, Cost Explorer uses dates).

Every outcome is logged as one structured line (outcome + action + error
type only — never parameters, payloads, or the token).

Protocol:
  GET  /            -> {"status": "ok"}            (no auth, liveness only)
  POST /            -> {"action": "<name>", "params": {...}}
                       Header: Authorization: Bearer <token>
"""
import hashlib
import hmac
import json
import os
import time
from datetime import date, datetime, timezone

import boto3
from botocore.config import Config

TOKEN_SHA256 = os.environ.get("TOKEN_SHA256", "")

# Revision 2.4: no account ID or bucket names are compiled in. The
# account ID is derived per request from the Lambda context's
# invoked_function_arn (no API call, and it cannot drift from the
# account the function actually runs in); the allowed bucket list
# comes from the OBSERVER_ALLOWED_BUCKETS env var (comma-separated
# bucket names), which the template sets from its bucket parameters.
# Both fail closed: when the account cannot be derived, account-scoped
# checks reject; when no buckets are configured, every bucket check
# rejects.
_ACCOUNT_ID = None


def _derive_account(context):
    global _ACCOUNT_ID
    _ACCOUNT_ID = None
    arn = getattr(context, "invoked_function_arn", None)
    if isinstance(arn, str):
        parts = arn.split(":")
        if len(parts) > 4 and parts[0] == "arn" and parts[4]:
            _ACCOUNT_ID = parts[4]
    return _ACCOUNT_ID


def _allowed_buckets():
    raw = os.environ.get("OBSERVER_ALLOWED_BUCKETS", "")
    return tuple(name.strip() for name in raw.split(",") if name.strip())
MAX_RESPONSE_BYTES = 1_000_000
MAX_LOG_WINDOW_MS = 7 * 24 * 3600 * 1000          # get/filter: milliseconds
MAX_QUERY_WINDOW_S = 7 * 24 * 3600                # start_query: seconds
MAX_METRIC_WINDOW_S = 31 * 24 * 3600              # cloudwatch: datetimes
MAX_COST_WINDOW_DAYS = 90

ALLOWED_LOG_GROUPS = ("/aws/lambda/handoff-blob-store", "/aws/lambda/muse-")
ALLOWED_FUNCTION_PREFIXES = ("handoff-blob-store", "muse-")
ALLOWED_STACK_PREFIXES = ("s3-blob-store", "muse-")
ALLOWED_BUDGET_PREFIX = "muse-"
def _policy_arn_prefix():
    if not _ACCOUNT_ID:
        return None
    return f"arn:aws:iam::{_ACCOUNT_ID}:policy/muse-"
OBSERVER_ROLE = "muse-observer"

_clients = {}


def client(service):
    if service not in _clients:
        _clients[service] = boto3.client(
            service,
            config=Config(retries={"max_attempts": 3, "mode": "standard"},
                          read_timeout=25, connect_timeout=5),
        )
    return _clients[service]


class Reject(Exception):
    """Scope or parameter validation failed; the call never reaches AWS."""


class BadRequest(Exception):
    """A parameter has the wrong type; this is a 400, not an AWS error."""


# ------------------------------------------------------------------ helpers
def _log(outcome, action=None, error_type=None, elapsed_ms=None):
    line = {"outcome": outcome}
    if action:
        line["action"] = action
    if error_type:
        line["error_type"] = error_type
    if elapsed_ms is not None:
        line["elapsed_ms"] = elapsed_ms
    print(json.dumps(line))


def _in_scope(value, prefixes):
    if not isinstance(value, str):
        raise BadRequest(f"scope value must be a string: {value!r}")
    return any(value.startswith(p) for p in prefixes)


def _log_group_names(params):
    """All log-group-identifying values present, under any spelling."""
    names = []
    for key in ("logGroupName", "logGroupIdentifier"):
        if params.get(key):
            names.append(params[key])
    for key in ("logGroupNames", "logGroupIdentifiers"):
        if params.get(key):
            if not isinstance(params[key], (list, tuple)):
                raise BadRequest(f"{key} must be a list")
            names.extend(params[key])
    return names


def _check_log_groups(params):
    names = _log_group_names(params)
    if not names and not params.get("logGroupNamePrefix"):
        raise Reject("a log group name or prefix is required")
    for n in names:
        if not _in_scope(n, ALLOWED_LOG_GROUPS):
            raise Reject(f"log group not in scope: {n}")
    prefix = params.get("logGroupNamePrefix")
    if prefix is not None and not isinstance(prefix, str):
        raise BadRequest("logGroupNamePrefix must be a string")
    if prefix and not _in_scope(prefix, ALLOWED_LOG_GROUPS):
        # The prefix must be at least as specific as an allowed prefix:
        # "/aws/lambda/" alone would enumerate groups outside scope.
        raise Reject(f"log group prefix not in scope: {prefix}")
    return params


def _window_ms(params):
    start, end = params.get("startTime"), params.get("endTime")
    if start is None or end is None:
        raise Reject("startTime and endTime are both required")
    if end - start > MAX_LOG_WINDOW_MS:
        raise Reject("log window exceeds 7 days")
    return params


def _window_s(params):
    start, end = params.get("startTime"), params.get("endTime")
    if start is None or end is None:
        raise Reject("startTime and endTime are both required")
    if end - start > MAX_QUERY_WINDOW_S:
        raise Reject("query window exceeds 7 days")
    return params


def _clamp_limit(params, cap=1000):
    if "limit" in params:
        params["limit"] = min(int(params["limit"]), cap)
    return params


def _parse_dt(value):
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    raise Reject(f"not a timestamp: {value!r}")


def _metric_window(params, start_key="StartTime", end_key="EndTime"):
    if params.get(start_key) is None or params.get(end_key) is None:
        raise Reject(f"{start_key} and {end_key} are both required")
    start = _parse_dt(params[start_key])
    end = _parse_dt(params[end_key])
    if (end - start).total_seconds() > MAX_METRIC_WINDOW_S:
        raise Reject("metric window exceeds 31 days")
    params[start_key], params[end_key] = start, end
    return params


def _check_function(params):
    name = params.get("FunctionName")
    if not name:
        raise Reject("FunctionName is required")
    if not _in_scope(name, ALLOWED_FUNCTION_PREFIXES):
        raise Reject(f"function not in scope: {name}")
    return params


def _check_stack(params):
    name = params.get("StackName")
    if not name:
        raise Reject("StackName is required")
    if not _in_scope(name, ALLOWED_STACK_PREFIXES):
        raise Reject(f"stack not in scope: {name}")
    return params


def _check_bucket(params):
    bucket = params.get("Bucket")
    if not bucket:
        raise Reject("Bucket is required")
    if bucket not in _allowed_buckets():
        raise Reject(f"bucket not in scope: {bucket}")
    return params


def _check_role(params):
    name = params.get("RoleName")
    if not name:
        raise Reject("RoleName is required")
    if name != OBSERVER_ROLE:
        raise Reject(f"role not in scope: {name}")
    return params


def _check_policy(params):
    arn = params.get("PolicyArn")
    if not arn:
        raise Reject("PolicyArn is required")
    prefix = _policy_arn_prefix()
    if not isinstance(arn, str) or not prefix or not arn.startswith(prefix):
        raise Reject(f"policy not in scope: {arn}")
    return params


def _check_cost_window(params):
    period = params.get("TimePeriod")
    if not period or not period.get("Start") or not period.get("End"):
        raise Reject("TimePeriod with Start and End is required")
    start = date.fromisoformat(str(period["Start"])[:10])
    end = date.fromisoformat(str(period["End"])[:10])
    if (end - start).days > MAX_COST_WINDOW_DAYS:
        raise Reject("cost window exceeds 90 days")
    return params


def _check_budget(params):
    name = params.get("BudgetName")
    if not name:
        raise Reject("BudgetName is required")
    if not name.startswith(ALLOWED_BUDGET_PREFIX):
        raise Reject(f"budget not in scope: {name}")
    _check_account(params)
    return params


def _check_account(params):
    acct = params.get("AccountId")
    if acct is not None and acct != _ACCOUNT_ID:
        raise Reject(f"account not in scope: {acct}")
    return params


def _require_query_id(params):
    if not params.get("queryId"):
        raise Reject("queryId is required")
    return params


def _chain(*checks):
    def run(params):
        for c in checks:
            params = c(params)
        return params
    return run


# ------------------------------------------------------------- action table
# name -> (service, method, allowed parameter names, cleaner or None)
# A cleaner validates AND returns the dict that will be passed to boto3.
# Actions whose cleaner is None have no scope-defining parameter; the
# reason for each is recorded in README.md ("Actions without a validator").
ACTIONS = {
    "sts.get_caller_identity": ("sts", "get_caller_identity", set(), None),
    # -- CloudWatch Logs ----------------------------------------------------
    "logs.describe_log_groups": ("logs", "describe_log_groups",
        {"logGroupNamePrefix", "nextToken", "limit", "includeLinkedAccounts"},
        _chain(_check_log_groups, lambda p: _clamp_limit(p, 50))),
    "logs.describe_log_streams": ("logs", "describe_log_streams",
        {"logGroupName", "logGroupIdentifier", "logStreamNamePrefix",
         "orderBy", "descending", "limit", "nextToken"},
        _chain(_check_log_groups, lambda p: _clamp_limit(p, 50))),
    "logs.get_log_events": ("logs", "get_log_events",
        {"logGroupName", "logGroupIdentifier", "logStreamName", "startTime",
         "endTime", "limit", "startFromHead", "nextToken", "unmask"},
        _chain(_check_log_groups, _window_ms, _clamp_limit)),
    "logs.filter_log_events": ("logs", "filter_log_events",
        {"logGroupName", "logGroupIdentifier", "logGroupNames",
         "logGroupIdentifiers", "logStreamNames", "startTime", "endTime",
         "filterPattern", "limit", "nextToken", "unmask"},
        _chain(_check_log_groups, _window_ms, _clamp_limit)),
    "logs.start_query": ("logs", "start_query",
        {"logGroupName", "logGroupNames", "logGroupIdentifiers", "startTime",
         "endTime", "queryString", "limit"},
        _chain(_check_log_groups, _window_s, _clamp_limit)),
    "logs.get_query_results": ("logs", "get_query_results",
        {"queryId"}, _require_query_id),
    "logs.stop_query": ("logs", "stop_query",
        {"queryId"}, _require_query_id),
    "logs.describe_queries": ("logs", "describe_queries",
        {"logGroupName", "status", "maxResults", "nextToken"},
        _check_log_groups),
    # -- CloudWatch Metrics --------------------------------------------------
    "cloudwatch.list_metrics": ("cloudwatch", "list_metrics",
        {"Namespace", "MetricName", "Dimensions", "NextToken",
         "RecentlyActive", "IncludeLinkedAccounts", "OwningAccount"}, None),
    "cloudwatch.get_metric_data": ("cloudwatch", "get_metric_data",
        {"MetricDataQueries", "StartTime", "EndTime", "ScanBy",
         "LabelOptions", "MaxDatapoints"},
        _metric_window),
    "cloudwatch.get_metric_statistics": ("cloudwatch", "get_metric_statistics",
        {"Namespace", "MetricName", "Dimensions", "StartTime", "EndTime",
         "Period", "Statistics", "ExtendedStatistics", "Unit"},
        _chain(
            lambda p: (_ for _ in ()).throw(Reject("Namespace and MetricName are required"))
            if not (p.get("Namespace") and p.get("MetricName")) else p,
            _metric_window)),
    "cloudwatch.describe_alarms": ("cloudwatch", "describe_alarms",
        {"AlarmNames", "AlarmNamePrefix", "AlarmRule", "StateValue",
         "ActionPrefix", "MaxRecords", "NextToken", "AlarmTypes",
         "SortBy", "SortOrder"}, None),
    "cloudwatch.describe_alarm_history": ("cloudwatch", "describe_alarm_history",
        {"AlarmName", "AlarmContributorId", "HistoryItemType", "StartDate",
         "EndDate", "MaxRecords", "NextToken", "ScanBy"},
        lambda p: _metric_window(p, "StartDate", "EndDate")),  # both bounds required (rev 2.1)
    # -- Lambda ---------------------------------------------------------------
    "lambda.list_functions": ("lambda", "list_functions",
        {"MasterRegion", "FunctionVersion", "MaxItems", "Marker"}, None),
    "lambda.get_function_configuration": ("lambda", "get_function_configuration",
        {"FunctionName", "Qualifier"}, _check_function),
    "lambda.list_versions_by_function": ("lambda", "list_versions_by_function",
        {"FunctionName", "MaxItems", "Marker"}, _check_function),
    "lambda.list_aliases": ("lambda", "list_aliases",
        {"FunctionName", "FunctionVersion", "MaxItems", "Marker"},
        _check_function),
    "lambda.get_function_url_config": ("lambda", "get_function_url_config",
        {"FunctionName", "Qualifier"}, _check_function),
    # -- CloudFormation --------------------------------------------------------
    "cloudformation.list_stacks": ("cloudformation", "list_stacks",
        {"StackStatusFilter", "NextToken"}, None),
    "cloudformation.describe_stacks": ("cloudformation", "describe_stacks",
        {"StackName", "NextToken"}, _check_stack),
    "cloudformation.describe_stack_events": ("cloudformation", "describe_stack_events",
        {"StackName", "NextToken"}, _check_stack),
    "cloudformation.describe_stack_resources": ("cloudformation", "describe_stack_resources",
        {"StackName", "LogicalResourceId", "PhysicalResourceId"}, _check_stack),
    "cloudformation.get_template_summary": ("cloudformation", "get_template_summary",
        {"StackName"}, _check_stack),
    # -- IAM (self only) ---------------------------------------------------------
    "iam.get_role": ("iam", "get_role", {"RoleName"}, _check_role),
    "iam.get_role_policy": ("iam", "get_role_policy",
        {"RoleName", "PolicyName"},
        _chain(_check_role, lambda p: p if p.get("PolicyName")
               else (_ for _ in ()).throw(Reject("PolicyName is required")))),
    "iam.list_attached_role_policies": ("iam", "list_attached_role_policies",
        {"RoleName", "MaxItems", "Marker"}, _check_role),
    "iam.list_role_policies": ("iam", "list_role_policies",
        {"RoleName", "MaxItems", "Marker"}, _check_role),
    "iam.get_policy": ("iam", "get_policy", {"PolicyArn"}, _check_policy),
    "iam.get_policy_version": ("iam", "get_policy_version",
        {"PolicyArn", "VersionId"},
        _chain(_check_policy, lambda p: p if p.get("VersionId")
               else (_ for _ in ()).throw(Reject("VersionId is required")))),
    # -- Cost Explorer / Budgets --------------------------------------------------
    "ce.get_cost_and_usage": ("ce", "get_cost_and_usage",
        {"TimePeriod", "Granularity", "Metrics", "GroupBy", "Filter",
         "NextPageToken"},
        _chain(_check_cost_window, lambda p: p if (p.get("Granularity") and p.get("Metrics"))
               else (_ for _ in ()).throw(Reject("Granularity and Metrics are required")))),
    "ce.get_cost_forecast": ("ce", "get_cost_forecast",
        {"TimePeriod", "Metric", "Granularity", "Filter",
         "PredictionIntervalLevel"},
        _chain(_check_cost_window, lambda p: p if p.get("Metric")
               else (_ for _ in ()).throw(Reject("Metric is required")))),
    "ce.get_dimension_values": ("ce", "get_dimension_values",
        {"TimePeriod", "Dimension", "Context", "SearchString", "NextPageToken"},
        _chain(_check_cost_window, lambda p: p if p.get("Dimension")
               else (_ for _ in ()).throw(Reject("Dimension is required")))),
    "ce.get_tags": ("ce", "get_tags",
        {"TimePeriod", "SearchString", "TagKey", "NextPageToken"},
        _check_cost_window),
    "budgets.describe_budget": ("budgets", "describe_budget",
        {"AccountId", "BudgetName"}, _check_budget),
    "budgets.describe_budget_actions_for_account": (
        "budgets", "describe_budget_actions_for_account",
        {"AccountId", "MaxResults", "NextToken"},
        _chain(lambda p: p if p.get("AccountId")
               else (_ for _ in ()).throw(Reject("AccountId is required")),
               _check_account)),
    # -- S3 bucket configuration ONLY ----------------------------------------------
    # There is deliberately no S3 action here that can list or read objects:
    # s3:ListBucket would permit listing the blob bucket's keys, which breaks
    # the blob store's by-label, no-list design; it is excluded from the IAM
    # policy as well.
    "s3.get_bucket_versioning": ("s3", "get_bucket_versioning",
        {"Bucket"}, _check_bucket),
    "s3.get_bucket_public_access_block": ("s3", "get_public_access_block",
        {"Bucket"}, _check_bucket),
    "s3.get_bucket_encryption": ("s3", "get_bucket_encryption",
        {"Bucket"}, _check_bucket),
    "s3.get_bucket_policy": ("s3", "get_bucket_policy",
        {"Bucket"}, _check_bucket),
    "s3.get_bucket_tagging": ("s3", "get_bucket_tagging",
        {"Bucket"}, _check_bucket),
}


def _redact_env(config):
    """Replace Environment variable VALUES with their names only.

    FunctionConfiguration shapes (returned by GetFunctionConfiguration,
    ListFunctions and ListVersionsByFunction) carry plaintext environment
    variables; IAM cannot filter response fields, so the handler must.
    """
    if isinstance(config, dict) and isinstance(config.get("Environment"), dict):
        variables = config["Environment"].get("Variables") or {}
        config = dict(config)
        config["Environment"] = {"VariableNames": sorted(variables)}
    return config


def _redact_result(action, result):
    if action == "lambda.get_function_configuration":
        return _redact_env(result)
    if action == "lambda.list_functions":
        result = dict(result)
        result["Functions"] = [_redact_env(f) for f in result.get("Functions", [])]
        return result
    if action == "lambda.list_versions_by_function":
        result = dict(result)
        result["Versions"] = [_redact_env(v) for v in result.get("Versions", [])]
        return result
    return result


def _authorised(headers):
    auth = ""
    for k, v in (headers or {}).items():
        if k.lower() == "authorization":
            auth = v or ""
    if not auth.startswith("Bearer "):
        return False
    digest = hashlib.sha256(auth[len("Bearer "):].encode()).hexdigest()
    return bool(TOKEN_SHA256) and hmac.compare_digest(digest, TOKEN_SHA256)


def _reply(status, payload):
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(payload, default=str),
    }


def handler(event, context):
    method = (event.get("requestContext", {}).get("http", {}) or {}).get("method", "GET")
    if method == "GET":
        return _reply(200, {"status": "ok", "service": "muse-observer"})
    if not _authorised(event.get("headers")):
        _log("unauthorised")
        return _reply(401, {"error": "unauthorised"})
    try:
        body = json.loads(event.get("body") or "{}")
    except (ValueError, TypeError):
        _log("bad_request", error_type="invalid_json")
        return _reply(400, {"error": "bad_request", "message": "body is not JSON"})
    if not isinstance(body, dict):
        _log("bad_request", error_type="body_not_object")
        return _reply(400, {"error": "bad_request", "message": "body must be a JSON object"})
    action = body.get("action", "")
    params = body.get("params", {})
    if not isinstance(params, dict):
        _log("bad_request", action=action if isinstance(action, str) else None,
             error_type="params_not_object")
        return _reply(400, {"error": "bad_request", "message": "params must be a JSON object"})
    if not isinstance(action, str):
        _log("bad_request", error_type="action_not_string")
        return _reply(400, {"error": "bad_request", "message": "action must be a string"})
    if action not in ACTIONS:
        _log("action_not_allowed", action=action)
        return _reply(403, {"error": "action_not_allowed", "message": str(action)})
    service, method_name, allowed_params, cleaner = ACTIONS[action]
    unknown = sorted(set(params) - allowed_params)
    if unknown:
        _log("parameter_not_allowed", action=action)
        return _reply(403, {"error": "parameter_not_allowed",
                            "message": f"not allowed for {action}: {', '.join(unknown)}"})
    _derive_account(context)
    started = time.time()
    try:
        cleaned = cleaner(dict(params)) if cleaner is not None else dict(params)
        result = getattr(client(service), method_name)(**cleaned)
        result.pop("ResponseMetadata", None)
        result = _redact_result(action, result)
    except BadRequest as exc:
        _log("bad_request", action=action, error_type="parameter_type",
             elapsed_ms=int((time.time() - started) * 1000))
        return _reply(400, {"error": "bad_request", "message": str(exc)})
    except (AttributeError, TypeError, ValueError) as exc:
        # A validator tripping over a wrongly-typed value is a client
        # error, not an AWS error: fail closed as 400, never 502.
        _log("bad_request", action=action, error_type=type(exc).__name__,
             elapsed_ms=int((time.time() - started) * 1000))
        return _reply(400, {"error": "bad_request", "message": str(exc)[:200]})
    except Reject as exc:
        _log("out_of_scope", action=action,
             elapsed_ms=int((time.time() - started) * 1000))
        return _reply(403, {"error": "out_of_scope", "message": str(exc)})
    except Exception as exc:  # boto3 ClientError and friends
        _log("aws_error", action=action, error_type=type(exc).__name__,
             elapsed_ms=int((time.time() - started) * 1000))
        return _reply(502, {"error": type(exc).__name__, "message": str(exc)[:500]})
    encoded = json.dumps(result, default=str)
    elapsed = int((time.time() - started) * 1000)
    if len(encoded.encode()) > MAX_RESPONSE_BYTES:
        _log("response_too_large", action=action, elapsed_ms=elapsed)
        return _reply(502, {
            "error": "response_too_large",
            "message": f"{len(encoded.encode())} bytes exceeds {MAX_RESPONSE_BYTES}; narrow the query",
            "action": action,
            "elapsed_ms": elapsed,
        })
    _log("success", action=action, elapsed_ms=elapsed)
    return _reply(200, {"action": action, "result": result})
