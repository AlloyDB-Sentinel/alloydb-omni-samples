#!/usr/bin/env python3
"""Run a resumable joint grid; share raw inputs and export only P/R/accuracy metrics."""
import argparse
import csv
import hashlib
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ['standard_user', 'maintenance_user', 'service_usage', 'batch_etl']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profiles', nargs='+', choices=PROFILES, default=['standard_user'])
    parser.add_argument('--windows', type=int, nargs='+', default=[100, 500, 800, 1000, 1500, 2500])
    parser.add_argument('--orders', type=int, nargs='+', default=[3, 7])
    parser.add_argument('--percentiles', type=float, nargs='+', default=[.95, .97, .99, .999])
    parser.add_argument('--seed-group', type=int, default=0)
    parser.add_argument('--training-windows', type=int, default=1000)
    parser.add_argument('--calibration-windows', type=int, default=10000)
    parser.add_argument('--validation-actions', type=int, default=1000000)
    parser.add_argument('--anomaly-proportion', type=float, default=.001)
    parser.add_argument('--anomaly-alphabet-config', type=Path,
                        help='Use an explicit anomaly action alphabet instead of the profile alphabet.')
    parser.add_argument('--anomaly-preferred-template', default='',
                        help='Optional preferred action in the explicit anomaly alphabet.')
    parser.add_argument('--anomaly-preferred-probability', type=float, default=.6)
    parser.add_argument('--match-training-unigrams', action='store_true',
                        help='Match profile training action proportions and shuffle anomalies without transition rules.')
    parser.add_argument('--output-dir', type=Path, default=ROOT/'output/parameter-grid-seed-0')
    args = parser.parse_args()
    if len(args.profiles) != len(set(args.profiles)):
        parser.error('profiles must be distinct')
    if not args.windows or any(w < 1 or w > 2147483647 for w in args.windows) or len(set(args.windows)) != len(args.windows):
        parser.error('window sizes must be distinct positive int32 values')
    if not args.orders or any(n < 1 or n > 10 for n in args.orders) or len(set(args.orders)) != len(args.orders):
        parser.error('maximum orders must be distinct and in [1,10]')
    if min(args.windows) < max(args.orders):
        parser.error('every window must be >= maximum n-gram order')
    if any(not 0 < p < 1 for p in args.percentiles) or len(set(args.percentiles)) != len(args.percentiles):
        parser.error('percentiles must be distinct and strictly between 0 and 1')
    if args.seed_group < 0 or args.training_windows < 2 or args.calibration_windows < 2 or args.validation_actions < max(args.windows):
        parser.error('require a nonnegative seed group, >=2 training/calibration windows, and enough validation actions')
    if not 0 <= args.anomaly_proportion <= 1 or abs(args.validation_actions*args.anomaly_proportion-round(args.validation_actions*args.anomaly_proportion)) > 1e-7:
        parser.error('anomaly proportion must yield a whole number of actions and be in [0,1]')
    if args.anomaly_preferred_template and args.anomaly_alphabet_config is None:
        parser.error('--anomaly-preferred-template requires --anomaly-alphabet-config')
    if args.match_training_unigrams and args.anomaly_alphabet_config is not None:
        parser.error('--match-training-unigrams cannot use an explicit anomaly alphabet')
    if args.anomaly_alphabet_config is not None and not args.anomaly_alphabet_config.resolve().is_file():
        parser.error('anomaly alphabet config does not exist')
    if args.anomaly_preferred_template and not 0 < args.anomaly_preferred_probability < 1:
        parser.error('preferred probability must be strictly between 0 and 1')
    out = args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    fingerprint = hashlib.sha256()
    for path in [Path(__file__).resolve(), ROOT/'bin/client', ROOT/'bin/generator']:
        with path.open('rb') as stream:
            fingerprint.update(hashlib.file_digest(stream, 'sha256').digest())
    for profile in args.profiles:
        command = [str(ROOT/'bin/client'), '--parameter_grid', '--timeout=6h',
                   f'--generator_bin={ROOT / "bin/generator"}',
                   f'--experiment_config=v2/client/configs/{profile}.textproto',
                   f'--output_dir={out}', f'--grid_profile={profile}',
                   f'--grid_windows={",".join(map(str, args.windows))}',
                   f'--grid_orders={",".join(map(str, args.orders))}',
                   f'--grid_percentiles={",".join(map(str, args.percentiles))}',
                   f'--grid_seed_group={args.seed_group}',
                   f'--grid_training_windows={args.training_windows}',
                   f'--grid_calibration_windows={args.calibration_windows}',
                   f'--grid_validation_actions={args.validation_actions}',
                   f'--grid_anomaly_proportion={args.anomaly_proportion}',
                   f'--grid_fingerprint={fingerprint.hexdigest()}']
        if args.anomaly_alphabet_config is not None:
            command += [f'--grid_anomaly_alphabet_config={args.anomaly_alphabet_config.resolve()}',
                        f'--grid_anomaly_preferred_template={args.anomaly_preferred_template}',
                        f'--grid_anomaly_preferred_probability={args.anomaly_preferred_probability}']
        if args.match_training_unigrams:
            command += ['--grid_match_training_unigrams']
        with (out/f'{profile}.log').open('a') as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            for line in process.stdout:
                log.write(line)
                log.flush()
                print(line, end='', flush=True)
            if process.wait() != 0:
                raise RuntimeError(f'{profile} failed; see {out / (profile + ".log")}')
        with (out/'results.csv').open() as stream:
            rows = [r for r in csv.DictReader(stream) if r['profile'] == profile]
        expected = len(args.windows)*len(args.orders)*len(args.percentiles)
        if len(rows) != expected:
            raise RuntimeError(f'{profile}: expected {expected} rows, got {len(rows)}')
        print(f'Processing done: {profile}, {len(rows)} rows; CSV: {out / "results.csv"}', flush=True)


if __name__ == '__main__':
    main()
