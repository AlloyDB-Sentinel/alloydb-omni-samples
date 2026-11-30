# Scenario 1: suspicious login settings sweep

Generated 2026-11-13 14:50 UTC. Validation weeks only; the test weeks were not scored.

- Data: 14 weeks from 2026-01-05 UTC (10 training, 2 validation, 2 test), seeds 42-51, generator settings `v1/client/connection_generator_config.textproto`.
- Defaults: `v2/experiments/scenario1_login/poisson_detection_config.textproto`. Each sweep changes one setting and keeps the rest at the defaults.
- Grading is per login. Metrics are averaged over seeds so each seed counts equally. Ranked by type average, among values with at most 15 false alarms per day; ties go to the value listed first.
- Seed spread: the standard deviation of the type average across seeds. A difference smaller than this may be noise.

## Defaults

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| defaults | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |

- Type average: the mean of the per-type columns, so a rare attack type counts as much as a common one.
- Attacks noticed: the share of attacks with at least one flagged login, averaged over types.
- Attacker type columns: the share of that type's logins flagged.

| Attacker type | Logins caught | Attacks noticed | Median time to first alert |
|---|---|---|---|
| internet scanner | 100.0% | 100.0% | 0s |
| burst attacker | 100.0% | 100.0% | 0s |
| password spray | 99.6% | 100.0% | 0s |
| stolen credentials | 50.2% | 50.8% | 0s |
| new user | 100.0% | 100.0% | 0s |
| odd hour login | 100.0% | 100.0% | 0s |

## `failed_login_burst.window`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1m | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 5m | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 15m | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1h | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 4h | 0.982 | 97.8% | 98.6% | 91.7% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| **24h** (best) | 0.982 | 97.8% | 98.6% | 91.7% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: failed_login_burst.window = 24h, type average 91.7% (+0.1 points vs defaults, seed spread ±1.2).

The `failed_login_burst` check on its own, against burst attacker logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| **1m** (best on its own) | 93.3% | 4.9 |
| 5m | 88.3% | 22.7 |
| 15m | 80.0% | 44.5 |
| 1h | 52.5% | 170.7 |
| 4h | 31.4% | 616.0 |
| 24h | 85.5% | 1011.9 |

## `failed_logins_per_address.window`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1m | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 5m | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 15m | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1h | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 4h | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| **24h** (best) | 0.982 | 97.8% | 98.7% | 91.7% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: failed_logins_per_address.window = 24h, type average 91.7% (+0.1 points vs defaults, seed spread ±1.2).

The `failed_logins_per_address` check on its own, against burst attacker and password spray logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| 1m | 88.8% | 0.0 |
| 5m | 96.3% | 0.0 |
| 15m | 95.5% | 0.0 |
| 1h | 94.1% | 0.0 |
| 4h | 92.1% | 0.2 |
| **24h** (best on its own) | 96.5% | 0.0 |

## `distinct_users_per_address.window`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1m | 0.983 | 98.0% | 98.5% | 91.6% | ±1.2 | 91.8% | 11.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 5m | 0.983 | 98.0% | 98.5% | 91.6% | ±1.2 | 91.8% | 11.8 | 100% | 100% | 100% | 50% | 100% | 100% |
| 15m | 0.983 | 98.0% | 98.5% | 91.6% | ±1.2 | 91.8% | 12.0 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1h | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| **4h** (best) | 0.980 | 97.5% | 98.6% | 91.6% | ±1.2 | 91.8% | 14.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 24h (too many false alarms) | 0.978 | 96.9% | 98.7% | 91.7% | ±1.2 | 91.8% | 18.6 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: distinct_users_per_address.window = 4h, type average 91.6% (+0.0 points vs defaults, seed spread ±1.2).

The `distinct_users_per_address` check on its own, against password spray logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| 1m | 95.3% | 0.1 |
| 5m | 98.1% | 0.2 |
| 15m | 98.2% | 0.3 |
| 1h | 98.3% | 1.1 |
| 4h | 98.7% | 3.1 |
| **24h** (best on its own) | 99.8% | 7.0 |

## `scanner.window`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1m** (best) | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 5m | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 15m | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1h | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 4h | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 24h | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: scanner.window = 1m, type average 91.6% (+0.0 points vs defaults, seed spread ±1.2).

The `scanner` check on its own, against internet scanner logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| **1m** (best on its own) | 70.2% | 0.0 |
| 5m | 70.2% | 0.0 |
| 15m | 70.2% | 0.0 |
| 1h | 70.2% | 0.0 |
| 4h | 70.2% | 0.0 |
| 24h | 70.2% | 0.0 |

## `failed_login_burst.max_poisson_tail_probability`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1e-3** (best) | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1e-4 | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1e-6 | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1e-9 | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: failed_login_burst.max_poisson_tail_probability = 1e-3, type average 91.6% (+0.0 points vs defaults, seed spread ±1.2).

The `failed_login_burst` check on its own, against burst attacker logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| 1e-3 | 84.3% | 92.2 |
| 1e-4 | 82.7% | 61.5 |
| 1e-6 | 80.0% | 44.5 |
| 1e-9 | 76.4% | 35.3 |

## `failed_logins_per_address.max_poisson_tail_probability`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1e-3** (best) | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1e-4 | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1e-6 | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1e-9 | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: failed_logins_per_address.max_poisson_tail_probability = 1e-3, type average 91.6% (+0.0 points vs defaults, seed spread ±1.2).

The `failed_logins_per_address` check on its own, against burst attacker and password spray logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| **1e-3** (best on its own) | 97.3% | 1.1 |
| 1e-4 | 96.4% | 0.0 |
| 1e-6 | 95.5% | 0.0 |
| 1e-9 | 93.7% | 0.0 |

## `distinct_users_per_address.max_poisson_tail_probability`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1e-3** (best) | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1e-4 | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1e-6 | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |
| 1e-9 | 0.982 | 97.8% | 98.6% | 91.6% | ±1.2 | 91.8% | 12.7 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: distinct_users_per_address.max_poisson_tail_probability = 1e-3, type average 91.6% (+0.0 points vs defaults, seed spread ±1.2).

The `distinct_users_per_address` check on its own, against password spray logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| **1e-3** (best on its own) | 98.3% | 1.1 |
| 1e-4 | 98.3% | 1.1 |
| 1e-6 | 98.3% | 1.1 |
| 1e-9 | 98.3% | 1.1 |
