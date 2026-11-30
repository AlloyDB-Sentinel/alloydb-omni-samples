# Scenario 1: suspicious login settings sweep

Generated 2026-11-13 07:08 UTC. Validation weeks only; the test weeks were not scored.

- Data: 14 weeks from 2026-01-05 UTC (10 training, 2 validation, 2 test), seeds 42-51, generator settings `v1/client/connection_generator_config.textproto`.
- Defaults: `v1/client/login_detection_config.textproto`. Each sweep changes one setting and keeps the rest at the defaults.
- Grading is per login. Metrics are averaged over seeds so each seed counts equally. Ranked by type average, among values with at most 15 false alarms per day; ties go to the value listed first.
- Seed spread: the standard deviation of the type average across seeds. A difference smaller than this may be noise.

## Defaults

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| defaults | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |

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
| odd hour login | 100.0% | 100.0% | 0s |

## `failed_login_burst.window`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1m | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 5m | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 15m | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 1h | 0.982 | 98.0% | 98.5% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 4h | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| **24h** (best) | 0.983 | 98.0% | 98.5% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |

Best: failed_login_burst.window = 24h, type average 91.6% (+0.1 points vs defaults, seed spread ±1.2).

The `failed_login_burst` check on its own, against burst attacker logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| **1m** (best on its own) | 94.9% | 11.2 |
| 5m | 88.7% | 24.4 |
| 15m | 74.6% | 31.6 |
| 1h | 17.8% | 41.0 |
| 4h | 0.7% | 2.5 |
| 24h | 53.9% | 444.8 |

## `failed_logins_per_address.window`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1m | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 5m | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 15m | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 1h | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.7 | 100% | 100% | 99% | 50% | 100% | 100% |
| 4h | 0.982 | 98.0% | 98.5% | 91.6% | ±1.2 | 91.8% | 11.7 | 100% | 100% | 99% | 50% | 100% | 100% |
| **24h** (best) | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: failed_logins_per_address.window = 24h, type average 91.7% (+0.1 points vs defaults, seed spread ±1.2).

The `failed_logins_per_address` check on its own, against burst attacker and password spray logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| 1m | 81.2% | 0.0 |
| 5m | 96.3% | 0.0 |
| 15m | 96.4% | 0.0 |
| 1h | 96.7% | 18.9 |
| 4h | 94.8% | 25.9 |
| **24h** (best on its own) | 97.4% | 6.3 |

## `distinct_users_per_address.window`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1m | 0.982 | 98.0% | 98.4% | 91.5% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 5m | 0.982 | 98.0% | 98.4% | 91.5% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 15m | 0.982 | 98.0% | 98.4% | 91.5% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 1h | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 4h | 0.983 | 98.0% | 98.5% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| **24h** (best) | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |

Best: distinct_users_per_address.window = 24h, type average 91.7% (+0.1 points vs defaults, seed spread ±1.2).

The `distinct_users_per_address` check on its own, against password spray logins:

| Value | Target logins caught | False fires/day |
|---|---|---|
| 1m | 81.5% | 0.0 |
| 5m | 96.0% | 0.0 |
| 15m | 96.1% | 0.0 |
| 1h | 96.4% | 0.0 |
| 4h | 97.3% | 0.0 |
| **24h** (best on its own) | 99.5% | 0.0 |

## `scanner.window`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1m** (best) | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 5m | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 15m | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 1h | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 4h | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |
| 24h | 0.982 | 98.0% | 98.4% | 91.6% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 99% | 50% | 100% | 100% |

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
