# Scenario 1: suspicious login settings sweep

Generated 2026-11-06 18:42 UTC. Validation weeks only; the test weeks were not scored.

- Data: 14 weeks from 2026-01-05 UTC (10 training, 2 validation, 2 test), seeds 42-51, generator settings `v1/client/connection_generator_config.textproto`.
- Defaults: `v1/client/login_detection_config.textproto`. Each sweep changes one setting and keeps the rest at the defaults.
- Grading is per login. Metrics are averaged over seeds so each seed counts equally. Ranked by type average; ties go to the value listed first.
- Seed spread: the standard deviation of the type average across seeds. A difference smaller than this may be noise.

## Defaults

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| defaults | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |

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

## `alert_line`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.958 | 91.9% | 100.0% | 100.0% | ±0.0 | 100.0% | 52.2 | 100% | 100% | 100% | 100% | 100% | 100% |
| 2 | 0.950 | 92.1% | 98.0% | 83.3% | ±0.0 | 83.3% | 49.8 | 100% | 100% | 100% | 100% | 100% | 0% |
| 3 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 4 | 0.962 | 98.5% | 94.1% | 58.0% | ±1.5 | 58.4% | 8.6 | 100% | 100% | 98% | 0% | 50% | 0% |
| 5 | 0.958 | 98.4% | 93.3% | 49.7% | ±0.1 | 50.0% | 8.6 | 100% | 100% | 98% | 0% | 0% | 0% |
| 6 | 0.872 | 100.0% | 77.3% | 41.0% | ±0.1 | 50.0% | 0.0 | 50% | 99% | 97% | 0% | 0% | 0% |

Best: alert_line = 1, type average 100.0% (+25.1 points vs defaults, seed spread ±0.0).
