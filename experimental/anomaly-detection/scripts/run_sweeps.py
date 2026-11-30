#!/usr/bin/env python3
"""Start isolated local services and run reproducible parameter sweeps (stdlib only)."""
import argparse
import contextlib
from pathlib import Path
import socket
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ["standard_user", "maintenance_user", "service_usage", "analytics",
            "batch_etl", "read_replica", "bursty_api", "noisy_client", "oltp_app"]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_ready(process, port):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Service exited; inspect service logs")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Service failed to start")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "output/parameter-sweeps")
    parser.add_argument("--profiles", nargs="+", choices=PROFILES, default=["standard_user"])
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--parameters", default="all", help="Legacy comma-separated sweep parameters, or all.")
    selection.add_argument("--vary", choices=["none", "max-order", "window-size", "threshold"],
                           help="Parameter to vary; none runs one fixed configuration per profile/repeat.")
    parser.add_argument("--points", type=int, default=20)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--fpr-limit", type=float, default=0.05)
    parser.add_argument("--window-min", type=int, default=0)
    parser.add_argument("--window-max", type=int, default=0)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--validation-actions", type=int, default=0)
    parser.add_argument("--anomaly-proportion", type=float, default=0.01,
                        help="Fraction of anomalous validation actions: 0.01 = 1%% (default), 0.001 = 0.1%%.")
    parser.add_argument("--max-order", type=int, choices=range(1, 11), default=3,
                        help="Default maximum n-gram order; also the order sweep upper bound unless --order-max is set.")
    parser.add_argument("--order-max", type=int, choices=range(1, 11),
                        help="Order sweep upper bound; tests prefixes 1..k.")
    parser.add_argument("--baseline-max-order", type=int, choices=range(1, 11),
                        help="Legacy override of --max-order for the fixed control order.")
    parser.add_argument("--window-size", type=int, default=300,
                        help="Default window length in actions; held fixed unless varying window size.")
    parser.add_argument("--threshold", type=float, default=0.99,
                        help="Default normal calibration percentile, strictly between 0 and 1; not a raw score cutoff.")
    parser.add_argument("--validation-seed", type=int, default=0)
    args = parser.parse_args()
    if args.window_size < 1 or args.window_size > 2147483647:
        parser.error("--window-size must be a positive int32")
    if not 0 < args.threshold < 1:
        parser.error("--threshold must be strictly between 0 and 1")
    if not 0 <= args.anomaly_proportion <= 1:
        parser.error("--anomaly-proportion must be finite and in [0,1]")
    baseline_order = args.baseline_max_order if args.baseline_max_order is not None else args.max_order
    if args.window_size < baseline_order:
        parser.error("--window-size must be >= the default max order")
    parameters = {"none": "baseline", "max-order": "max_n", "window-size": "window_length", "threshold": "calibration_percentile"}.get(args.vary, args.parameters)
    order_max = args.order_max if args.order_max is not None else args.max_order
    out = args.output_dir.resolve()
    models = out / "models"
    models.mkdir(parents=True, exist_ok=True)
    processes = []
    try:
        with contextlib.ExitStack() as stack:
            ports = []
            for binary, directory_flag in [("training-service", "model_dir"), ("prediction-service", "models_dir")]:
                port = free_port()
                log = stack.enter_context((out / (binary + ".log")).open("a"))
                proc = subprocess.Popen([str(ROOT / "bin" / binary), f"--port={port}", f"--{directory_flag}={models}"], cwd=ROOT, stdout=log, stderr=log)
                processes.append(proc)
                wait_ready(proc, port)
                ports.append(port)
            for profile in args.profiles:
                with (out / (profile + ".log")).open("a") as log:
                    subprocess.run([
                        str(ROOT / "bin/client"), f"--generator_bin={ROOT / 'bin/generator'}",
                        f"--experiment_config=v2/client/configs/{profile}.textproto",
                        f"--output_dir={out / profile}", f"--server_addr=localhost:{ports[0]}",
                        f"--prediction_server_addr=localhost:{ports[1]}", f"--sweep={parameters}",
                        f"--sweep_points={args.points}", f"--sweep_repeats={args.repeats}", f"--sweep_workers={args.workers}",
                        f"--sweep_fpr_limit={args.fpr_limit}",
                        f"--sweep_validation_seed={args.validation_seed}", f"--sweep_validation_actions={args.validation_actions}", f"--sweep_max_n={order_max}",
                        f"--sweep_baseline_max_n={baseline_order}",
                        f"--sweep_baseline_window={args.window_size}", f"--sweep_baseline_percentile={args.threshold}",
                        f"--sweep_anomaly_proportion={args.anomaly_proportion}",
                        f"--sweep_window_min={args.window_min}", f"--sweep_window_max={args.window_max}",
                    ], cwd=ROOT, stdout=log, stderr=log, check=True)
                print(f"Completed {profile}: {out / profile}", flush=True)
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
        for proc in processes:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    main()
