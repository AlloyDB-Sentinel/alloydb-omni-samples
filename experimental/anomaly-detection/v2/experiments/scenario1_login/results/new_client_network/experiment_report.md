# Scenario 1: suspicious login settings sweep

Generated 2026-11-13 17:25 UTC. Validation weeks only; the test weeks were not scored.

- Data: 14 weeks from 2026-01-05 UTC (10 training, 2 validation, 2 test), seeds 42-51, generator settings `v1/client/connection_generator_config.textproto`.
- Defaults: `v1/client/login_detection_config.textproto`. Each sweep changes one setting and keeps the rest at the defaults.
- Grading is per login. Metrics are averaged over seeds so each seed counts equally. Ranked by type average, among values with at most 15 false alarms per day; ties go to the value listed first.
- Seed spread: the standard deviation of the type average across seeds. A difference smaller than this may be noise.

## Defaults

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| defaults | 0.990 | 98.0% | 100.0% | 100.0% | ±0.0 | 100.0% | 11.6 | 100% | 100% | 100% | 100% | 100% | 100% |

- Type average: the mean of the per-type columns, so a rare attack type counts as much as a common one.
- Attacks noticed: the share of attacks with at least one flagged login, averaged over types.
- Attacker type columns: the share of that type's logins flagged.

| Attacker type | Logins caught | Attacks noticed | Median time to first alert |
|---|---|---|---|
| internet scanner | 100.0% | 100.0% | 0s |
| burst attacker | 100.0% | 100.0% | 0s |
| password spray | 100.0% | 100.0% | 0s |
| stolen credentials | 100.0% | 100.0% | 0s |
| new user | 100.0% | 100.0% | 0s |
| odd hour login | 100.0% | 100.0% | 0s |

## `new_client_network.enabled`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| false | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| **true** (best) | 0.990 | 98.0% | 100.0% | 100.0% | ±0.0 | 100.0% | 11.6 | 100% | 100% | 100% | 100% | 100% | 100% |

Best: new_client_network.enabled = true, type average 100.0% (+0.0 points vs defaults, seed spread ±0.0).

## `new_client_network.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** (best) | 0.990 | 98.0% | 100.0% | 100.0% | ±0.0 | 100.0% | 11.6 | 100% | 100% | 100% | 100% | 100% | 100% |
| 2 | 0.990 | 98.0% | 100.0% | 100.0% | ±0.0 | 100.0% | 11.6 | 100% | 100% | 100% | 100% | 100% | 100% |
| 3 | 0.990 | 98.0% | 100.0% | 100.0% | ±0.0 | 100.0% | 11.6 | 100% | 100% | 100% | 100% | 100% | 100% |

Best: new_client_network.weight = 1, type average 100.0% (+0.0 points vs defaults, seed spread ±0.0).

## `new_client_network.ipv4_prefix_length`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **8** (best) | 0.990 | 98.0% | 100.0% | 100.0% | ±0.0 | 100.0% | 11.6 | 100% | 100% | 100% | 100% | 100% | 100% |
| 16 | 0.990 | 98.0% | 100.0% | 100.0% | ±0.0 | 100.0% | 11.6 | 100% | 100% | 100% | 100% | 100% | 100% |
| 24 (too many false alarms) | 0.983 | 96.7% | 100.0% | 100.0% | ±0.0 | 100.0% | 20.0 | 100% | 100% | 100% | 100% | 100% | 100% |

Best: new_client_network.ipv4_prefix_length = 8, type average 100.0% (+0.0 points vs defaults, seed spread ±0.0).

## `new_client_address.weight`

| Value | F1 | Precision | Recall | Type average | Seed spread | Attacks noticed | False alarms/day | internet scanner | burst attacker | password spray | stolen credentials | new user | odd hour login |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 0.983 | 98.0% | 98.6% | 91.7% | ±1.2 | 91.8% | 11.6 | 100% | 100% | 100% | 50% | 100% | 100% |
| **2** (best) | 0.990 | 98.0% | 100.0% | 100.0% | ±0.0 | 100.0% | 11.6 | 100% | 100% | 100% | 100% | 100% | 100% |
| 3 (too many false alarms) | 0.983 | 96.6% | 100.0% | 100.0% | ±0.0 | 100.0% | 20.6 | 100% | 100% | 100% | 100% | 100% | 100% |

Best: new_client_address.weight = 2, type average 100.0% (+0.0 points vs defaults, seed spread ±0.0).
