# Kubernetes Manifest Policy Auditor

[![CI](https://github.com/GarciaVillenaLuis/kubernetes-devsecops-admission-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/GarciaVillenaLuis/kubernetes-devsecops-admission-sentinel/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> Pod Security Standards and CIS checks for your manifests — offline, before they ever reach a cluster.

An offline auditor for Kubernetes YAML/JSON manifests. It checks workloads
against Pod Security Standards (baseline/restricted) and CIS Kubernetes
benchmark themes — privileged containers, privilege escalation, root users,
missing resource limits, host namespaces — and can emit an
`admission.k8s.io` AdmissionReview response for a supplied payload, so the
same logic can be evaluated in CI before anything is deployed.

## Quick start

```bash
git clone https://github.com/GarciaVillenaLuis/kubernetes-devsecops-admission-sentinel.git
cd kubernetes-devsecops-admission-sentinel
pip install -r requirements.txt
python3 k8s_admission_sentinel.py --file samples/ --level restricted
python3 k8s_admission_sentinel.py --stats
```

## How it works

- `k8s_admission_sentinel.py` — manifest parser (PyYAML when available, with a
  built-in fallback), PSS/CIS rule checks, table/JSON output and
  AdmissionReview generation. Samples include hardened and vulnerable
  workloads; the test suite covers parser edge cases and rule behaviour.

## Limitations — read before relying on it

- **Offline auditor, not a deployed admission controller**: there is no HTTPS
  webhook server, TLS, or `ValidatingWebhookConfiguration` here. It evaluates
  manifests and payloads you give it; it does not intercept a live cluster.
- Rule coverage is a focused PSS/CIS subset, not the full CIS benchmark.
- `--stats` reports only local sample data; it does not measure your cluster.

## Author

**Luis García Villena** — Security Transformation Analyst at Accenture, focused on
cybersecurity GRC and transformation (ISO 27001, NIST CSF 2.0, DORA, IAM,
third-party risk and cloud security). [LinkedIn](https://www.linkedin.com/in/luis-garcia-villena/)

Personal project, built and maintained outside work. No client or employer material.
Licensed under the [Apache License 2.0](LICENSE).
