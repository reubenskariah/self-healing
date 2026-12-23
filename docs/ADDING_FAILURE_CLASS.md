# Adding a New Failure Class (Zero Code Changes)

The agent uses `PlaybookRegistry` to auto-discover every `*.yaml` file in `app/playbooks/`. Adding failure class #10 requires **no Python edits**.

## Steps

1. Create a new file, e.g. `app/playbooks/10_cost_anomaly.yaml`:

```yaml
id: cost_anomaly
name: Cloud Compute or Query Cost Anomaly
failure_class: "10. Cost anomaly"
version: "1.0.0"
description: Unexpected surge in warehouse scan bytes, worker autoscaling, or cloud spend.
is_fallback: false
detection_signals:
  - query bytes scanned spike
  - billing budget threshold breached
  - runaway autoscaling or backfill loop
component_types:
  - service
  - pipeline
  - infra
priority_tools:
  - get_metrics
  - list_pipeline_runs
  - list_git_commits
  - get_configs
  - query_logs
lineage_focus: upstream_and_downstream
hypothesis_templates:
  - A recent SQL change removed a partition filter and triggered full-table scans.
  - A retry or backfill loop repeatedly executed an expensive job.
verification_checks:
  - Compare scan bytes and run counts before vs after the most recent commit.
  - Confirm whether autoscaling hit its configured ceiling.
remediation_patterns:
  - Restore partition pruning predicate or tighten query bytes-billed cap.
  - Recommend pausing runaway schedule pending human approval.
risk_checklist:
  - Setting overly tight byte caps may fail legitimate monthly reporting jobs.
```

2. Validate it with the built-in validator:
```bash
python -m app.cli validate-playbook app/playbooks/10_cost_anomaly.yaml
```

3. Confirm auto-discovery:
```bash
python -m app.cli list-playbooks
```

Stage 1 will now automatically include `cost_anomaly` in its classification catalog and route matching incidents to your playbook!
