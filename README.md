# Apiiro Technical Support Diagnostics CLI

A Python CLI tool for technical support engineers working with SaaS/AppSec platforms. Provides automated diagnostics for SCM integrations, REST API health checks, CI/CD pipeline monitoring, and incident triage workflows.

## Features

- **SCM Integration Health Check** -- Validate connectivity and authentication for GitHub, GitLab, and Bitbucket integrations
- **REST API Endpoint Validation** -- Test API endpoints with authentication, measure response times, and detect error patterns
- **CI/CD Pipeline Status Monitor** -- Check pipeline health across Jenkins, GitHub Actions, and GitLab CI configurations
- **Cloud Environment Diagnostics** -- Verify AWS/GCP service connectivity and configuration baselines
- **Incident Triage Automation** -- Classify and prioritize incoming support cases based on error signatures and severity patterns

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Run SCM integration health check
python support_diagnostics.py scm-check --provider github --token $GITHUB_TOKEN --org my-org

# Validate REST API endpoint
python support_diagnostics.py api-check --url https://api.example.com/v1/status --auth-token $API_TOKEN

# Monitor CI/CD pipeline status
python support_diagnostics.py pipeline-status --provider github-actions --repo owner/repo --token $GH_TOKEN

# Run cloud environment diagnostics
python support_diagnostics.py cloud-diag --provider aws --region us-east-1

# Triage an incident from log data
python support_diagnostics.py triage --log-file sample_data/incident_logs.json --severity-threshold warning
```

## Project Structure

```
apiiro-technical-support-poc/
├── support_diagnostics.py    # Main CLI entry point
├── tests/
│   └── test_diagnostics.py   # Unit tests
├── sample_data/
│   ├── incident_logs.json    # Sample incident log data
│   └── api_responses.json    # Sample API response patterns
├── requirements.txt
├── .gitignore
└── README.md
```

## Technologies

- Python 3.8+
- argparse (CLI framework)
- requests (HTTP/API calls)
- json (data processing)

## License

MIT
