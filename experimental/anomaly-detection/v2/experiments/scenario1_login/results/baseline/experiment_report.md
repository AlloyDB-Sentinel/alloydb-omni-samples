# Scenario 1: suspicious login settings sweep

Generated 2026-11-06 18:03 UTC. Validation weeks only; the test weeks were not scored.

- Data: 14 weeks from 2026-01-05 UTC (10 training, 2 validation, 2 test), seeds 42-51, generator settings `v1/client/connection_generator_config.textproto`.
- Defaults: `v1/client/login_detection_config.textproto`. Each sweep changes one setting and keeps the rest at the defaults.
- Grading is per login. Metrics are averaged over seeds so each seed counts equally. Ranked by F1.

## Defaults

| Value | F1 | Precision | Recall | Type average | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| defaults | 0.974 | 98.4% | 96.4% | 74.9% | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |

- Type average: the mean of the per-type columns, so a rare attack type counts as much as a common one.
- Attacks noticed: the share of attacks with at least one flagged login, averaged over types.
- Attacker type columns: the share of that type's logins flagged.

| Attacker type | Logins caught | Attacks noticed | Median time to first alert |
|---|---|---|---|
| internet scanner | 100.0% | 100.0% | 0s |
| burst attacker | 100.0% | 100.0% | 0s |
| password spray | 99.2% | 100.0% | 0s |
| stolen credentials | 50.2% | 50.8% | 0s |
| new user | 100.0% | 100.0% | 0s |
| odd hour login | 0.0% | 0.0% | never alerted |
