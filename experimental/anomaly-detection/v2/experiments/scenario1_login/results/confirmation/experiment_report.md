# Scenario 1: suspicious login settings sweep

Generated 2026-11-13 15:07 UTC. Validation weeks only; the test weeks were not scored.

- Data: 14 weeks from 2026-01-05 UTC (10 training, 2 validation, 2 test), seeds 42-51, generator settings `v1/client/connection_generator_config.textproto`.
- Defaults: `v1/client/login_detection_config.textproto`. Each sweep changes one setting and keeps the rest at the defaults.
- Grading is per login. Metrics are averaged over seeds so each seed counts equally. Ranked by type average, among values with at most 15 false alarms per day; ties go to the value listed first.
- Seed spread: the standard deviation of the type average across seeds. A difference smaller than this may be noise.

## Defaults

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| defaults | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |

- Type average: the mean of the per-type columns, so a rare attack type counts as much as a common one.
- Attacks noticed: the share of attacks with at least one flagged login, averaged over types.
- Attacker type columns: the share of that type's logins flagged.

| Attacker type | Logins caught | Attacks noticed | Median time to first alert |
|---|---|---|---|
| internet scanner | 100.0% | 100.0% | 0s |
| burst attacker | 100.0% | 100.0% | 0s |
| password spray | 99.9% | 100.0% | 0s |
| stolen credentials | 50.2% | 50.8% | 0s |
| new user | 100.0% | 100.0% | 0s |
| odd hour login | 100.0% | 100.0% | 0s |

## `alert_line`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 (too many false alarms) | 0.979 | 95.8% | 100.0% | 100.0% | ±0.0 | 100.0% | 25.6 | 100% | 100% | 100% | 100% | 100% | 100% |
| 2 (too many false alarms) | 0.979 | 95.8% | 100.0% | 100.0% | ±0.0 | 100.0% | 25.6 | 100% | 100% | 100% | 100% | 100% | 100% |
| **3** (best) | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 4 | 0.971 | 98.4% | 95.9% | 66.6% | ±2.2 | 66.8% | 9.2 | 100% | 100% | 100% | 50% | 50% | 0% |
| 5 | 0.971 | 98.4% | 95.9% | 66.6% | ±2.2 | 66.8% | 9.2 | 100% | 100% | 100% | 50% | 50% | 0% |
| 6 | 0.879 | 100.0% | 78.4% | 49.5% | ±1.6 | 58.4% | 0.0 | 50% | 99% | 98% | 0% | 50% | 0% |

Best: alert_line = 3, type average 91.7% (+0.0 points vs defaults, seed spread ±1.2).

## `new_client_address.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 2 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 3 (too many false alarms) | 0.983 | 96.6% | 100.0% | 100.0% | ±0.0 | 100.0% | 20.6 | 100% | 100% | 100% | 100% | 100% | 100% |
| 4 (too many false alarms) | 0.983 | 96.6% | 100.0% | 100.0% | ±0.0 | 100.0% | 20.6 | 100% | 100% | 100% | 100% | 100% | 100% |

Best: new_client_address.weight = 1, type average 91.7% (+0.0 points vs defaults, seed spread ±1.2).

## `new_db_user.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 0.979 | 98.0% | 97.9% | 83.3% | ±2.2 | 83.5% | 11.6 | 100% | 100% | 100% | 50% | 50% | 100% |
| 2 | 0.979 | 98.0% | 97.9% | 83.3% | ±2.2 | 83.5% | 11.6 | 100% | 100% | 100% | 50% | 50% | 100% |
| **3** (best) | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 4 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: new_db_user.weight = 3, type average 91.7% (+0.0 points vs defaults, seed spread ±1.2).

## `odd_hour.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 0.975 | 98.4% | 96.6% | 75.0% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 100% | 50% | 100% | 0% |
| 2 | 0.975 | 98.4% | 96.6% | 75.0% | ±1.2 | 75.1% | 9.2 | 100% | 100% | 100% | 50% | 100% | 0% |
| **3** (best) | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 4 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: odd_hour.weight = 3, type average 91.7% (+0.0 points vs defaults, seed spread ±1.2).

## `failed_login_burst.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 2 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 3 (too many false alarms) | 0.979 | 97.2% | 98.6% | 91.7% | ±1.2 | 91.8% | 16.5 | 100% | 100% | 100% | 50% | 100% | 100% |
| 4 (too many false alarms) | 0.979 | 97.2% | 98.6% | 91.7% | ±1.2 | 91.8% | 16.5 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: failed_login_burst.weight = 1, type average 91.7% (+0.0 points vs defaults, seed spread ±1.2).

The `failed_login_burst` check on its own, against burst attacker logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| **1** (best on its own) | 93.3% | 4.9 |
| 2 | 93.3% | 4.9 |
| 3 | 93.3% | 4.9 |
| 4 | 93.3% | 4.9 |

## `failed_logins_per_address.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 2 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 3 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 4 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: failed_logins_per_address.weight = 1, type average 91.7% (+0.0 points vs defaults, seed spread ±1.2).

The `failed_logins_per_address` check on its own, against burst attacker and password spray logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| **1** (best on its own) | 96.4% | 0.0 |
| 2 | 96.4% | 0.0 |
| 3 | 96.4% | 0.0 |
| 4 | 96.4% | 0.0 |

## `distinct_users_per_address.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 2 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 3 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 4 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: distinct_users_per_address.weight = 1, type average 91.7% (+0.0 points vs defaults, seed spread ±1.2).

The `distinct_users_per_address` check on its own, against password spray logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| **1** (best on its own) | 99.5% | 0.0 |
| 2 | 99.5% | 0.0 |
| 3 | 99.5% | 0.0 |
| 4 | 99.5% | 0.0 |

## `scanner.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 2 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 3 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| 4 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: scanner.weight = 1, type average 91.7% (+0.0 points vs defaults, seed spread ±1.2).

The `scanner` check on its own, against internet scanner logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| **1** (best on its own) | 70.2% | 0.0 |
| 2 | 70.2% | 0.0 |
| 3 | 70.2% | 0.0 |
| 4 | 70.2% | 0.0 |
