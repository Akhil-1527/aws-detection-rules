# aws-detection-rules

Detection-as-code for AWS. A library of [Sigma](https://github.com/SigmaHQ/sigma)
rules (plus ready-to-run CloudWatch Logs Insights queries) for the attacker
behaviour worth alerting on in CloudTrail. The rules are version-controlled,
reviewed, and validated in CI like any other code.

These are the defensive half of my
[cloudtrail-hunter](https://github.com/Akhil-1527/cloudtrail-hunter): that tool
hunts an export interactively; these rules deploy the same logic as standing
detections in a SIEM.

## Detections

| Rule | ATT&CK | Level |
|------|--------|-------|
| Root account usage | T1078.004 | high |
| Console login without MFA | T1078 | high |
| CloudTrail logging disabled/deleted | T1562.008 | high |
| GuardDuty disabled | T1562.001 | high |
| IAM administrative policy attached | T1098 | high |
| IAM access key created | T1098.001 | medium |
| Security group opened to the internet | T1190 | medium |
| S3 bucket made public | T1530 | medium |
| IAM user created | T1136.003 | low |
| Console login failure | T1110 | low |

## Layout

```
sigma/        Sigma detection rules (vendor-neutral YAML)
cloudwatch/   CloudWatch Logs Insights queries (paste-and-run)
scripts/      validate_rules.py (structural CI check for the rules)
```

## Using the rules

**Sigma → your SIEM.** Convert with [sigma-cli](https://github.com/SigmaHQ/sigma-cli):

```bash
pip install sigma-cli
sigma convert -t <backend> -p <pipeline> sigma/aws_root_account_usage.yml
```

Backends exist for Splunk, Elastic, Sentinel, and others, so the same rule
compiles to whatever platform you run.

**CloudWatch.** Paste a query from `cloudwatch/` into Logs Insights against your
CloudTrail log group, or wire it to a metric filter + alarm (see my
[aws-secure-baseline](https://github.com/Akhil-1527/aws-secure-baseline), which
ships those alarms).

## Validation

Every rule is checked for required fields, a unique UUID, a valid level, an
ATT&CK tag, and a detection condition:

```bash
pip install pyyaml
python3 scripts/validate_rules.py
```

Run it in CI to keep contributions consistent.
