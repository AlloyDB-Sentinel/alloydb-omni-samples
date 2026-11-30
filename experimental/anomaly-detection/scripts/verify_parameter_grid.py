#!/usr/bin/env python3
"""Independently verify grid CSVs from compact scores and the labeled JSONL stream."""
import argparse
import csv
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify(root, profile, all_rows):
    manifest_path = root/'manifests'/f'{profile}.json'
    spec = json.loads(manifest_path.read_text())
    manifest_hash = digest(manifest_path)
    shared = root/'inputs'/profile
    marker = json.loads((shared/'complete.json').read_text())
    assert marker['Manifest'] == manifest_hash
    for name, expected in marker['Files'].items():
        assert digest(shared/name) == expected, (profile, name, 'input fingerprint')
    windows = spec['windows']
    total = spec['validation_actions']
    labels = {w: [False]*(total//w) for w in windows}
    schedule = json.loads((shared/'validation/schedule.json').read_text())
    chunks = schedule['chunks']
    chunk_index = anomalies = count = 0
    alphabet = {json.loads(s) for s in re.findall(r'normalized_query_template:\s*("(?:[^"\\]|\\.)*")', (shared/'generator_config.textproto').read_text())}
    attack_alphabet = {json.loads(s) for s in re.findall(r'normalized_query_template:\s*("(?:[^"\\]|\\.)*")', (shared/'validation/anomaly_generator.textproto').read_text())}
    novel_anomalies = 0
    action_types = Counter()
    for position, line in enumerate((shared/'validation/logs.jsonl').open()):
        record = json.loads(line)
        count += 1
        while chunk_index < len(chunks) and position >= chunks[chunk_index]['start_action'] + chunks[chunk_index]['num_actions']:
            chunk_index += 1
        chunk = chunks[chunk_index] if chunk_index < len(chunks) else None
        positive = chunk is not None and position >= chunk['start_action']
        assert record['is_ground_truth_anomalous'] == positive
        assert record['ground_truth_segment_id'] == (chunk['segment_id'] if positive else '')
        action = record['normalized_query_template']
        assert action in (attack_alphabet if positive else alphabet)
        if positive:
            anomalies += 1
            novel_anomalies += action not in alphabet
            action_types[action.split()[0]] += 1
            for width in windows:
                index = position//width
                if index < len(labels[width]):
                    labels[width][index] = True
    assert count == total and anomalies == schedule['anomalous_actions']
    assert anomalies == round(total*spec['anomaly_proportion'])
    rows = [r for r in all_rows if r['profile'] == profile]
    expected_keys = {(spec['seed_group'], n, w, p) for n in spec['max_orders'] for w in windows for p in spec['percentiles']}
    keys = {(int(r['seed']), int(r['max_order']), int(r['window_size']), float(r['calibration_percentile'])) for r in rows}
    assert keys == expected_keys and len(rows) == len(keys)
    by_key = {(int(r['max_order']), int(r['window_size']), float(r['calibration_percentile'])): r for r in rows}
    maximum_error = 0.0
    for width in windows:
        batch = root/'batches'/profile/f'window-{width:04}'
        done = json.loads((batch/'complete.json').read_text())
        assert done['Manifest'] == manifest_hash
        for name, expected in done['Files'].items():
            assert digest(batch/name) == expected, (profile, width, name)
        cache = json.loads((batch/'score_cache.json').read_text())
        assert cache['Window'] == width
        assert cache['ExpectedAnomalous'] == labels[width]
        assert cache['CalibrationActions'] == width*spec['calibration_windows_per_setting']
        assert cache['ValidationActions'] == total and cache['AnomalousActions'] == anomalies
        assert cache['TrailingActions'] == total % width
        for order in spec['max_orders']:
            scores = cache['Orders'][str(order)]
            calibration = sorted(scores['Calibration'])
            assert len(calibration) == spec['calibration_windows_per_setting']
            assert len(scores['Validation']) == len(labels[width])
            for percentile in spec['percentiles']:
                threshold = calibration[math.ceil(percentile*len(calibration))-1]
                tp = fp = tn = fn = 0
                for score, positive in zip(scores['Validation'], labels[width]):
                    flagged = score > threshold
                    if positive and flagged: tp += 1
                    elif positive: fn += 1
                    elif flagged: fp += 1
                    else: tn += 1
                expected = {'precision': tp/(tp+fp) if tp+fp else None,
                            'recall': tp/(tp+fn) if tp+fn else None,
                            'accuracy': (tp+tn)/(tp+fp+tn+fn)}
                row = by_key[order, width, percentile]
                for key, value in expected.items():
                    if value is None:
                        assert row[key] == ''
                    else:
                        error = abs(float(row[key])-value)
                        assert error < 1e-9, (profile, width, order, percentile, key)
                        maximum_error = max(maximum_error, error)
    result = {'profile': profile, 'passed': True, 'checked_rows': len(rows), 'verified_validation_actions': count,
              'verified_anomalous_actions': anomalies, 'checked_window_labelings': sum(map(len, labels.values())),
              'maximum_metric_rounding_error': maximum_error, 'all_input_and_batch_fingerprints_match': True,
              # Raw generator-template novelty is not model-token novelty:
              # the n-gram model consolidates SQL templates to action types.
              'novel_anomalous_templates': novel_anomalies, 'anomalous_action_types': dict(action_types)}
    (root/'audit').mkdir(exist_ok=True)
    (root/'audit'/f'{profile}.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--profiles', nargs='+')
    args = parser.parse_args()
    root = args.output
    with (root/'results.csv').open() as stream:
        reader = csv.DictReader(stream)
        assert reader.fieldnames == ['profile', 'seed', 'max_order', 'window_size', 'calibration_percentile', 'precision', 'recall', 'accuracy']
        rows = list(reader)
    all_keys = [tuple(r[k] for k in ['profile', 'seed', 'max_order', 'window_size', 'calibration_percentile']) for r in rows]
    assert len(all_keys) == len(set(all_keys)), 'duplicate merged CSV rows'
    profiles = args.profiles or sorted(p.stem for p in (root/'manifests').glob('*.json'))
    results = [verify(root, p, rows) for p in profiles]
    (root/'verification.json').write_text(json.dumps({'passed': True, 'profiles': results}, indent=2)+'\n')


if __name__ == '__main__':
    main()
