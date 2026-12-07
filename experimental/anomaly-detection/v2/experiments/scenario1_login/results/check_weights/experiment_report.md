# Scenario 1: suspicious login settings sweep

Generated 2026-11-06 20:44 UTC. Validation weeks only; the test weeks were not scored.

- Data: 14 weeks from 2026-01-05 UTC (10 training, 2 validation, 2 test), seeds 42-51, generator settings `v1/client/connection_generator_config.textproto`.
- Defaults: `v1/client/login_detection_config.textproto`. Each sweep changes one setting and keeps the rest at the defaults.
- Grading is per login. Metrics are averaged over seeds so each seed counts equally. Ranked by type average, among values with at most 15 false alarms per day; ties go to the value listed first.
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

## `new_client_address.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 0.966 | 98.5% | 94.9% | 66.4% | ±0.1 | 66.7% | 8.6 | 100% | 100% | 98% | 0% | 100% | 0% |
| **2** (best) | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 3 (too many false alarms) | 0.975 | 96.9% | 98.0% | 83.3% | ±0.0 | 83.3% | 18.2 | 100% | 100% | 100% | 100% | 100% | 0% |
| 4 (too many false alarms) | 0.975 | 96.9% | 98.0% | 83.3% | ±0.0 | 83.3% | 18.2 | 100% | 100% | 100% | 100% | 100% | 0% |

Best: new_client_address.weight = 2, type average 74.9% (+0.0 points vs defaults, seed spread ±1.2).

## `new_db_user.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 0.966 | 98.4% | 94.9% | 58.2% | ±1.2 | 58.5% | 9.2 | 100% | 100% | 99% | 50% | 0% | 0% |
| 2 | 0.970 | 98.4% | 95.7% | 66.5% | ±2.2 | 66.8% | 9.2 | 100% | 100% | 99% | 50% | 50% | 0% |
| **3** (best) | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 4 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |

Best: new_db_user.weight = 3, type average 74.9% (+0.0 points vs defaults, seed spread ±1.2).

## `odd_hour.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 2 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| **3** (best) | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 4 | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |

Best: odd_hour.weight = 3, type average 91.6% (+16.7 points vs defaults, seed spread ±1.2).

## `failed_login_burst.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 2 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 3 (too many false alarms) | 0.949 | 93.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 40.8 | 100% | 100% | 99% | 50% | 100% | 0% |
| 4 (too many false alarms) | 0.949 | 93.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 40.8 | 100% | 100% | 99% | 50% | 100% | 0% |

Best: failed_login_burst.weight = 1, type average 74.9% (+0.0 points vs defaults, seed spread ±1.2).

## `failed_logins_per_address.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 2 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 3 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 4 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |

Best: failed_logins_per_address.weight = 1, type average 74.9% (+0.0 points vs defaults, seed spread ±1.2).

## `distinct_users_per_address.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 2 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 3 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 4 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |

Best: distinct_users_per_address.weight = 1, type average 74.9% (+0.0 points vs defaults, seed spread ±1.2).

## `scanner.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 2 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 3 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |
| 4 | 0.974 | 98.4% | 96.4% | 74.9% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 99% | 50% | 100% | 0% |

Best: scanner.weight = 1, type average 74.9% (+0.0 points vs defaults, seed spread ±1.2).
