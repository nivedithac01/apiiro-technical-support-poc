"""Unit tests for support_diagnostics.py"""

import json
import sys
import os
from pathlib import Path
from unittest.mock import patch, MagicMock

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from support_diagnostics import classify_incident, build_parser, SEVERITY_LEVELS


class TestClassifyIncident:
    """Test incident classification logic."""

    def test_authentication_by_token_keyword(self):
        entry = {"message": "Token expired for GitHub integration", "source": "scm"}
        assert classify_incident(entry) == "authentication"

    def test_authentication_by_401(self):
        entry = {"message": "API returned 401 unauthorized", "source": "api"}
        assert classify_incident(entry) == "authentication"

    def test_authentication_by_permission(self):
        entry = {"message": "Permission denied accessing repository", "source": "github"}
        assert classify_incident(entry) == "authentication"

    def test_connectivity_by_timeout(self):
        entry = {"message": "Connection timeout after 30s", "source": "network"}
        assert classify_incident(entry) == "connectivity"

    def test_connectivity_by_dns(self):
        entry = {"message": "DNS resolution failed for api.example.com", "source": "infra"}
        assert classify_incident(entry) == "connectivity"

    def test_cicd_by_pipeline(self):
        entry = {"message": "Pipeline build #123 failed", "source": "jenkins"}
        assert classify_incident(entry) == "ci_cd"

    def test_cicd_by_deploy(self):
        entry = {"message": "Deploy to production failed", "source": "cd"}
        assert classify_incident(entry) == "ci_cd"

    def test_api_integration(self):
        entry = {"message": "REST endpoint /v1/scans returned 500", "source": "app"}
        assert classify_incident(entry) == "api_integration"

    def test_scm_integration_github(self):
        entry = {"message": "GitHub webhook delivery failed", "source": "scm"}
        assert classify_incident(entry) == "scm_integration"

    def test_scm_integration_gitlab(self):
        entry = {"message": "GitLab repository sync delayed", "source": "scm"}
        assert classify_incident(entry) == "scm_integration"

    def test_database(self):
        entry = {"message": "PostgreSQL connection pool exhausted", "source": "db"}
        assert classify_incident(entry) == "database"

    def test_cloud_infrastructure_by_source(self):
        entry = {"message": "Service degradation detected", "source": "aws-us-east-1"}
        assert classify_incident(entry) == "cloud_infrastructure"

    def test_general_fallback(self):
        entry = {"message": "Scheduled maintenance window starting", "source": "ops"}
        assert classify_incident(entry) == "general"


class TestSeverityLevels:
    """Test severity level ordering."""

    def test_critical_highest(self):
        assert SEVERITY_LEVELS["critical"] > SEVERITY_LEVELS["error"]

    def test_error_above_warning(self):
        assert SEVERITY_LEVELS["error"] > SEVERITY_LEVELS["warning"]

    def test_warning_above_info(self):
        assert SEVERITY_LEVELS["warning"] > SEVERITY_LEVELS["info"]

    def test_all_levels_present(self):
        assert set(SEVERITY_LEVELS.keys()) == {"critical", "error", "warning", "info"}


class TestCLIParser:
    """Test argument parser configuration."""

    def test_scm_check_command(self):
        parser = build_parser()
        args = parser.parse_args(["scm-check", "--provider", "github", "--org", "test-org"])
        assert args.command == "scm-check"
        assert args.provider == "github"
        assert args.org == "test-org"

    def test_api_check_command(self):
        parser = build_parser()
        args = parser.parse_args(["api-check", "--url", "https://example.com/health"])
        assert args.command == "api-check"
        assert args.url == "https://example.com/health"
        assert args.method == "GET"

    def test_pipeline_status_command(self):
        parser = build_parser()
        args = parser.parse_args(["pipeline-status", "--provider", "github-actions", "--repo", "owner/repo"])
        assert args.command == "pipeline-status"
        assert args.provider == "github-actions"

    def test_cloud_diag_command(self):
        parser = build_parser()
        args = parser.parse_args(["cloud-diag", "--provider", "aws", "--region", "eu-west-1"])
        assert args.command == "cloud-diag"
        assert args.region == "eu-west-1"

    def test_triage_command(self):
        parser = build_parser()
        args = parser.parse_args(["triage", "--log-file", "logs.json", "--severity-threshold", "error"])
        assert args.command == "triage"
        assert args.severity_threshold == "error"

    def test_triage_default_threshold(self):
        parser = build_parser()
        args = parser.parse_args(["triage", "--log-file", "logs.json"])
        assert args.severity_threshold == "warning"


class TestTriageWithSampleData:
    """Test triage command against sample data."""

    def test_triage_sample_logs(self):
        sample_file = Path(__file__).parent.parent / "sample_data" / "incident_logs.json"
        if not sample_file.exists():
            return  # Skip if sample data not available

        with open(sample_file) as f:
            logs = json.load(f)

        # Verify sample data structure
        assert isinstance(logs, list)
        assert len(logs) > 0
        for entry in logs:
            assert "severity" in entry
            assert "message" in entry
            assert "source" in entry

    def test_classify_sample_entries(self):
        sample_file = Path(__file__).parent.parent / "sample_data" / "incident_logs.json"
        if not sample_file.exists():
            return

        with open(sample_file) as f:
            logs = json.load(f)

        categories = [classify_incident(entry) for entry in logs]
        # Should have diverse categories in sample data
        unique_categories = set(categories)
        assert len(unique_categories) >= 3, f"Expected diverse categories, got: {unique_categories}"


if __name__ == "__main__":
    # Simple test runner
    import traceback
    test_classes = [
        TestClassifyIncident,
        TestSeverityLevels,
        TestCLIParser,
        TestTriageWithSampleData,
    ]
    passed = 0
    failed = 0
    for cls in test_classes:
        instance = cls()
        for method_name in dir(instance):
            if method_name.startswith("test_"):
                try:
                    getattr(instance, method_name)()
                    passed += 1
                    print(f"  PASS: {cls.__name__}.{method_name}")
                except Exception as e:
                    failed += 1
                    print(f"  FAIL: {cls.__name__}.{method_name}: {e}")
                    traceback.print_exc()

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed > 0 else 0)
