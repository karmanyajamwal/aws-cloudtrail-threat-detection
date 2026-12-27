# CloudTrail ingestion and alert delivery tests

Run from the repository root with Python 3.12.

```sh
python -B -m unittest discover -s tests -v
```

The suite loads both Lambda handlers with a mock SDK and dummy settings.
It uses synthetic events and requires only the Python standard library.
No AWS account, credentials or network access are needed.

## Baseline at `9ac3453`

Seven tests ran on Python 3.12.16. One passed and six failed with assertions.
The command returns a nonzero exit status until the implementation meets the
expectations below or the proposed requirements are revised.

| Scenario | Observed | Expected |
| --- | --- | --- |
| EventBridge detail | Pass. The raw event reached the mocked S3 client and one normalized row was written. | Preserve the original event and extract the identity, source and MFA fields. |
| Duplicate delivery | Fail. Two deliveries of the same event produced two distinct keys. | Keep one row and preserve its processing state. |
| Empty filtered page | Fail. The handler scored zero rows despite a continuation key. | Follow the cursor and score the row on the next page. |
| SNS failure | Fail. The row was already marked processed when publication failed. A second invocation made no new publish attempt. | Allow a later invocation to retry the failed notification. |
| Direct CloudTrail records | Fail. The handler skipped the unwrapped record inside `Records`. | Accept a raw CloudTrail batch as an additional input format. |
| One root console login | Fail. The score was 0 and no alert fired. | Flag the root login for review. |
| One root and 24 IAM console logins in the same hour | Fail. The root score was about 4.90 and no alert fired. | Flag only the root login for review. |

## How to interpret the failures

**Reliability.** Random keys allow a replay to create a second row. A scan
can return no matches on a page while still providing a continuation key.
Writing the processed flag before publishing can lose an alert. The retry
test sets the threshold to -1 to isolate delivery from scoring.

**Input coverage.** The documented path uses EventBridge. Supporting raw
CloudTrail records would extend that path. The fixture represents parsed
CloudTrail JSON, not an S3 notification.

**Proposed detection policy.** A root console login warrants review in both
fixtures. The current detector uses batch-relative scores for hour and root
status and requires a score strictly above 5 by default. It has no explicit
root login rule. An alert here would prompt investigation, not establish
that an account was compromised.

These tests exercise handler logic. They do not verify deployed permissions,
AWS service behavior, concurrent writes, delivery guarantees or the quality
of thresholds on production traffic.
