#!/usr/bin/env python3
"""
Apiiro Technical Support Diagnostics CLI

A diagnostic toolkit for technical support engineers working with SaaS/AppSec
platforms. Provides automated health checks for SCM integrations, REST API
endpoints, CI/CD pipelines, cloud environments, and incident triage.
"""

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


# ---------------------------------------------------------------------------
# SCM Integration Health Check
# ---------------------------------------------------------------------------

def scm_check(args):
    """Validate connectivity and authentication for SCM providers."""
    provider = args.provider.lower()
    token = args.token
    org = args.org

    endpoints = {
        "github": {
            "base_url": f"https://api.github.com/orgs/{org}",
            "auth_header": "token",
            "rate_limit_url": "https://api.github.com/rate_limit",
        },
        "gitlab": {
            "base_url": f"https://gitlab.com/api/v4/groups/{org}",
            "auth_header": "Bearer",
            "rate_limit_url": None,
        },
        "bitbucket": {
            "base_url": f"https://api.bitbucket.org/2.0/workspaces/{org}",
            "auth_header": "Bearer",
            "rate_limit_url": None,
        },
    }

    if provider not in endpoints:
        print(f"[ERROR] Unsupported SCM provider: {provider}")
        print(f"  Supported: {', '.join(endpoints.keys())}")
        return 1

    config = endpoints[provider]
    results = {
        "provider": provider,
        "org": org,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks": [],
    }

    # Check 1: Authentication
    auth_check = {"name": "authentication", "status": "unknown"}
    if HAS_REQUESTS and token:
        try:
            headers = {"Authorization": f"{config['auth_header']} {token}"}
            resp = requests.get(config["base_url"], headers=headers, timeout=10)
            if resp.status_code == 200:
                auth_check["status"] = "pass"
                auth_check["detail"] = f"Authenticated to {provider} org '{org}'"
            elif resp.status_code == 401:
                auth_check["status"] = "fail"
                auth_check["detail"] = "Invalid or expired token"
            elif resp.status_code == 403:
                auth_check["status"] = "fail"
                auth_check["detail"] = "Token lacks required permissions"
            else:
                auth_check["status"] = "warn"
                auth_check["detail"] = f"Unexpected status: {resp.status_code}"
        except requests.exceptions.Timeout:
            auth_check["status"] = "fail"
            auth_check["detail"] = "Connection timed out"
        except requests.exceptions.ConnectionError:
            auth_check["status"] = "fail"
            auth_check["detail"] = "Connection refused or DNS failure"
    elif not token:
        auth_check["status"] = "skip"
        auth_check["detail"] = "No token provided -- running in dry-run mode"
    else:
        auth_check["status"] = "skip"
        auth_check["detail"] = "requests library not installed"

    results["checks"].append(auth_check)

    # Check 2: Rate limits (GitHub only)
    if provider == "github" and HAS_REQUESTS and token:
        rate_check = {"name": "rate_limit", "status": "unknown"}
        try:
            headers = {"Authorization": f"token {token}"}
            resp = requests.get(config["rate_limit_url"], headers=headers, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                remaining = data.get("resources", {}).get("core", {}).get("remaining", 0)
                limit = data.get("resources", {}).get("core", {}).get("limit", 0)
                if remaining > limit * 0.1:
                    rate_check["status"] = "pass"
                else:
                    rate_check["status"] = "warn"
                rate_check["detail"] = f"{remaining}/{limit} requests remaining"
            else:
                rate_check["status"] = "warn"
                rate_check["detail"] = f"Could not fetch rate limits: {resp.status_code}"
        except Exception as e:
            rate_check["status"] = "fail"
            rate_check["detail"] = str(e)
        results["checks"].append(rate_check)

    # Output
    print(json.dumps(results, indent=2))
    failed = sum(1 for c in results["checks"] if c["status"] == "fail")
    return 1 if failed > 0 else 0


# ---------------------------------------------------------------------------
# REST API Endpoint Validation
# ---------------------------------------------------------------------------

def api_check(args):
    """Test a REST API endpoint for health and response quality."""
    url = args.url
    auth_token = args.auth_token
    method = args.method.upper()

    results = {
        "url": url,
        "method": method,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks": [],
    }

    if not HAS_REQUESTS:
        print("[ERROR] requests library required. Install with: pip install requests")
        return 1

    # Connectivity and response check
    conn_check = {"name": "connectivity", "status": "unknown"}
    try:
        headers = {}
        if auth_token:
            headers["Authorization"] = f"Bearer {auth_token}"

        start = time.time()
        if method == "GET":
            resp = requests.get(url, headers=headers, timeout=15)
        elif method == "POST":
            resp = requests.post(url, headers=headers, json={}, timeout=15)
        else:
            resp = requests.request(method, url, headers=headers, timeout=15)
        elapsed_ms = round((time.time() - start) * 1000)

        conn_check["response_code"] = resp.status_code
        conn_check["response_time_ms"] = elapsed_ms

        if 200 <= resp.status_code < 300:
            conn_check["status"] = "pass"
            conn_check["detail"] = f"Healthy ({resp.status_code}) in {elapsed_ms}ms"
        elif 400 <= resp.status_code < 500:
            conn_check["status"] = "fail"
            conn_check["detail"] = f"Client error: {resp.status_code}"
        elif 500 <= resp.status_code < 600:
            conn_check["status"] = "fail"
            conn_check["detail"] = f"Server error: {resp.status_code}"
        else:
            conn_check["status"] = "warn"
            conn_check["detail"] = f"Unexpected status: {resp.status_code}"

        # Response time threshold
        perf_check = {"name": "performance", "status": "unknown"}
        if elapsed_ms < 500:
            perf_check["status"] = "pass"
            perf_check["detail"] = f"Response time {elapsed_ms}ms (< 500ms threshold)"
        elif elapsed_ms < 2000:
            perf_check["status"] = "warn"
            perf_check["detail"] = f"Response time {elapsed_ms}ms (500-2000ms range)"
        else:
            perf_check["status"] = "fail"
            perf_check["detail"] = f"Response time {elapsed_ms}ms (> 2000ms threshold)"
        results["checks"].append(perf_check)

    except requests.exceptions.Timeout:
        conn_check["status"] = "fail"
        conn_check["detail"] = "Request timed out (15s)"
    except requests.exceptions.ConnectionError:
        conn_check["status"] = "fail"
        conn_check["detail"] = "Connection refused or DNS failure"
    except Exception as e:
        conn_check["status"] = "fail"
        conn_check["detail"] = str(e)

    results["checks"].insert(0, conn_check)

    print(json.dumps(results, indent=2))
    failed = sum(1 for c in results["checks"] if c["status"] == "fail")
    return 1 if failed > 0 else 0


# ---------------------------------------------------------------------------
# CI/CD Pipeline Status Monitor
# ---------------------------------------------------------------------------

def pipeline_status(args):
    """Check CI/CD pipeline health for a repository."""
    provider = args.provider.lower()
    repo = args.repo
    token = args.token

    results = {
        "provider": provider,
        "repo": repo,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks": [],
    }

    if provider == "github-actions":
        if not HAS_REQUESTS or not token:
            results["checks"].append({
                "name": "workflow_runs",
                "status": "skip",
                "detail": "Token or requests library not available",
            })
        else:
            url = f"https://api.github.com/repos/{repo}/actions/runs?per_page=5"
            headers = {"Authorization": f"token {token}"}
            try:
                resp = requests.get(url, headers=headers, timeout=10)
                if resp.status_code == 200:
                    runs = resp.json().get("workflow_runs", [])
                    if not runs:
                        results["checks"].append({
                            "name": "workflow_runs",
                            "status": "warn",
                            "detail": "No workflow runs found",
                        })
                    else:
                        failed_runs = [r for r in runs if r.get("conclusion") == "failure"]
                        success_runs = [r for r in runs if r.get("conclusion") == "success"]
                        status = "pass" if len(failed_runs) == 0 else "fail" if len(failed_runs) > 2 else "warn"
                        results["checks"].append({
                            "name": "workflow_runs",
                            "status": status,
                            "detail": f"Last 5 runs: {len(success_runs)} passed, {len(failed_runs)} failed",
                            "runs": [
                                {
                                    "id": r["id"],
                                    "name": r.get("name", ""),
                                    "status": r.get("status", ""),
                                    "conclusion": r.get("conclusion", ""),
                                    "created_at": r.get("created_at", ""),
                                }
                                for r in runs
                            ],
                        })
                else:
                    results["checks"].append({
                        "name": "workflow_runs",
                        "status": "fail",
                        "detail": f"API returned {resp.status_code}",
                    })
            except Exception as e:
                results["checks"].append({
                    "name": "workflow_runs",
                    "status": "fail",
                    "detail": str(e),
                })
    else:
        results["checks"].append({
            "name": "provider_support",
            "status": "skip",
            "detail": f"Provider '{provider}' not yet implemented. Supported: github-actions",
        })

    print(json.dumps(results, indent=2))
    failed = sum(1 for c in results["checks"] if c["status"] == "fail")
    return 1 if failed > 0 else 0


# ---------------------------------------------------------------------------
# Cloud Environment Diagnostics
# ---------------------------------------------------------------------------

def cloud_diag(args):
    """Run basic cloud environment connectivity diagnostics."""
    provider = args.provider.lower()
    region = args.region

    results = {
        "provider": provider,
        "region": region,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks": [],
    }

    service_endpoints = {
        "aws": {
            "s3": f"https://s3.{region}.amazonaws.com",
            "sts": f"https://sts.{region}.amazonaws.com",
        },
        "gcp": {
            "compute": "https://compute.googleapis.com",
            "storage": "https://storage.googleapis.com",
        },
    }

    if provider not in service_endpoints:
        print(f"[ERROR] Unsupported cloud provider: {provider}")
        print(f"  Supported: {', '.join(service_endpoints.keys())}")
        return 1

    if not HAS_REQUESTS:
        print("[ERROR] requests library required.")
        return 1

    for service, url in service_endpoints[provider].items():
        check = {"name": f"{service}_connectivity", "status": "unknown"}
        try:
            start = time.time()
            resp = requests.head(url, timeout=10)
            elapsed_ms = round((time.time() - start) * 1000)
            check["status"] = "pass" if resp.status_code < 500 else "fail"
            check["detail"] = f"{service}: {resp.status_code} in {elapsed_ms}ms"
            check["response_time_ms"] = elapsed_ms
        except requests.exceptions.Timeout:
            check["status"] = "fail"
            check["detail"] = f"{service}: timed out"
        except requests.exceptions.ConnectionError:
            check["status"] = "fail"
            check["detail"] = f"{service}: connection failed"
        except Exception as e:
            check["status"] = "fail"
            check["detail"] = f"{service}: {str(e)}"
        results["checks"].append(check)

    print(json.dumps(results, indent=2))
    failed = sum(1 for c in results["checks"] if c["status"] == "fail")
    return 1 if failed > 0 else 0


# ---------------------------------------------------------------------------
# Incident Triage Automation
# ---------------------------------------------------------------------------

SEVERITY_LEVELS = {"critical": 4, "error": 3, "warning": 2, "info": 1}


def triage(args):
    """Classify and prioritize incidents from log data."""
    log_file = Path(args.log_file)
    threshold = args.severity_threshold.lower()

    if not log_file.exists():
        print(f"[ERROR] Log file not found: {log_file}")
        return 1

    threshold_level = SEVERITY_LEVELS.get(threshold, 1)

    with open(log_file, "r") as f:
        try:
            logs = json.load(f)
        except json.JSONDecodeError as e:
            print(f"[ERROR] Invalid JSON in log file: {e}")
            return 1

    if not isinstance(logs, list):
        logs = [logs]

    results = {
        "log_file": str(log_file),
        "threshold": threshold,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_entries": len(logs),
        "incidents": [],
        "summary": {},
    }

    severity_counts = {"critical": 0, "error": 0, "warning": 0, "info": 0}

    for entry in logs:
        severity = entry.get("severity", "info").lower()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

        entry_level = SEVERITY_LEVELS.get(severity, 0)
        if entry_level >= threshold_level:
            incident = {
                "severity": severity,
                "message": entry.get("message", ""),
                "source": entry.get("source", "unknown"),
                "timestamp": entry.get("timestamp", ""),
                "category": classify_incident(entry),
            }
            results["incidents"].append(incident)

    results["summary"] = severity_counts
    results["filtered_count"] = len(results["incidents"])

    # Sort by severity (highest first)
    results["incidents"].sort(
        key=lambda x: SEVERITY_LEVELS.get(x["severity"], 0), reverse=True
    )

    print(json.dumps(results, indent=2))
    critical_count = severity_counts.get("critical", 0)
    return 1 if critical_count > 0 else 0


def classify_incident(entry):
    """Classify an incident by error pattern."""
    message = entry.get("message", "").lower()
    source = entry.get("source", "").lower()

    if any(kw in message for kw in ["auth", "token", "permission", "401", "403"]):
        return "authentication"
    if any(kw in message for kw in ["database", "query", "postgres", "mysql"]):
        return "database"
    if any(kw in message for kw in ["timeout", "connection", "dns", "unreachable"]):
        return "connectivity"
    if any(kw in message for kw in ["pipeline", "build", "deploy", "ci/cd"]):
        return "ci_cd"
    if any(kw in message for kw in ["api", "endpoint", "rest", "graphql"]):
        return "api_integration"
    if any(kw in message for kw in ["scm", "github", "gitlab", "bitbucket", "repo"]):
        return "scm_integration"
    if any(kw in source for kw in ["aws", "gcp", "azure", "cloud"]):
        return "cloud_infrastructure"
    return "general"


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------

def build_parser():
    """Build the argument parser for the diagnostics CLI."""
    parser = argparse.ArgumentParser(
        description="Apiiro Technical Support Diagnostics CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python support_diagnostics.py scm-check --provider github --token $TOKEN --org my-org
  python support_diagnostics.py api-check --url https://api.example.com/health
  python support_diagnostics.py pipeline-status --provider github-actions --repo owner/repo --token $TOKEN
  python support_diagnostics.py cloud-diag --provider aws --region us-east-1
  python support_diagnostics.py triage --log-file sample_data/incident_logs.json
        """,
    )
    subparsers = parser.add_subparsers(dest="command", help="Diagnostic command to run")

    # scm-check
    scm = subparsers.add_parser("scm-check", help="SCM integration health check")
    scm.add_argument("--provider", required=True, choices=["github", "gitlab", "bitbucket"])
    scm.add_argument("--token", default=None, help="Authentication token")
    scm.add_argument("--org", required=True, help="Organization or workspace name")

    # api-check
    api = subparsers.add_parser("api-check", help="REST API endpoint validation")
    api.add_argument("--url", required=True, help="API endpoint URL")
    api.add_argument("--auth-token", default=None, help="Bearer token")
    api.add_argument("--method", default="GET", help="HTTP method (default: GET)")

    # pipeline-status
    pipe = subparsers.add_parser("pipeline-status", help="CI/CD pipeline status monitor")
    pipe.add_argument("--provider", required=True, help="CI/CD provider (e.g. github-actions)")
    pipe.add_argument("--repo", required=True, help="Repository (owner/repo)")
    pipe.add_argument("--token", default=None, help="Authentication token")

    # cloud-diag
    cloud = subparsers.add_parser("cloud-diag", help="Cloud environment diagnostics")
    cloud.add_argument("--provider", required=True, choices=["aws", "gcp"])
    cloud.add_argument("--region", default="us-east-1", help="Cloud region")

    # triage
    tri = subparsers.add_parser("triage", help="Incident triage from log data")
    tri.add_argument("--log-file", required=True, help="Path to JSON log file")
    tri.add_argument("--severity-threshold", default="warning",
                     choices=["info", "warning", "error", "critical"],
                     help="Minimum severity to include (default: warning)")

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 0

    commands = {
        "scm-check": scm_check,
        "api-check": api_check,
        "pipeline-status": pipeline_status,
        "cloud-diag": cloud_diag,
        "triage": triage,
    }

    handler = commands.get(args.command)
    if handler:
        return handler(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
