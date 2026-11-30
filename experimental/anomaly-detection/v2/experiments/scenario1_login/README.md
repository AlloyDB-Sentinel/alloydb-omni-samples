# Scenario 1: suspicious login tuning

Tunes the weights and thresholds of the login checks
(`v1/client/login_detection_config.textproto`) on the validation weeks.

From `experimental/anomaly-detection`, with Go 1.23 or later:

```sh
go run ./v2/experiments/scenario1_login \
  --sweep=odd_hour.weight=1,2,3 \
  --sweep=alert_line=2,3,4,5
go test ./v2/experiments/scenario1_login
```

For each seed (42-51 by default) the command:
1. Generates 14 weeks of connection events into a temporary folder.
2. Builds the login profile from the 10 training weeks.
3. Loads the 2 validation weeks into memory and deletes the generated files.
4. Scores and grades the validation weeks once per settings combination.

Each `--sweep` changes one setting (any number or on/off field in
`LoginDetectionConfig`, by its dotted path) and keeps the rest at the defaults.
The defaults are always scored too. The test weeks are never scored here; run
them once with the final settings.

It writes to `results/` (or `--output`):
- `experiment_report.md`: one table per sweep with the best value marked.
- `summary.csv`: every combination averaged over the seeds.
- `per_seed.csv`: every combination on every seed, for auditing.

The CSV files are not committed, since they are large data files. Rerun the
sweep to regenerate them. The committed `experiment_report.md` has the results.

Settings are ranked by F1 averaged over seeds. `--objective_beta=2` ranks by F2
instead, which counts recall twice as much as precision. Disk use peaks at about
one seed's generated data (2.4 GB at the current generator settings) and is
freed after each seed.
