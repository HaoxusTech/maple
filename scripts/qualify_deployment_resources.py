"""Check reported whole-deployment measurements for a Maple release."""

import argparse
import json
from statistics import median
from pathlib import Path


IDLE_LIMIT_BYTES = 4_000_000_000
GROWTH_PERCENT = 5
COUNT_FIELDS = ('containers', 'local_services', 'database_connections')
SAMPLE_FIELDS = ('timestamp_seconds', 'ram_bytes', 'private_bytes', 'cache_bytes', 'live_workers', 'live_chat', 'model_gateways', *COUNT_FIELDS)
EVIDENCE_FIELDS = ('revision', 'deployment', 'traffic_evidence', 'lifecycle_evidence',
                   'inventory_evidence', 'gateway_evidence')


def number(record, field, *, minimum=0):
    value = record.get(field)
    if type(value) is not int or value < minimum:
        raise ValueError(f'{field} must be an integer of at least {minimum}')
    return value


def phase_summary(report, phase, worker_limit):
    samples = report.get(phase)
    if not isinstance(samples, list) or len(samples) < 3:
        raise ValueError(f'{phase} requires at least three samples')
    for sample in samples:
        if not isinstance(sample, dict):
            raise ValueError(f'{phase} samples must be objects')
        for field in SAMPLE_FIELDS:
            number(sample, field, minimum=int(field in ('ram_bytes', 'containers')))
        if sample['live_chat'] > 7 or sample['private_bytes'] + sample['cache_bytes'] > sample['ram_bytes']:
            raise ValueError(f'{phase} invalid memory accounting or exceeded MW')
        if not sample['private_bytes']:
            raise ValueError(f'{phase} missing private memory')
        if sample['live_workers'] > worker_limit or sample['model_gateways'] != 1:
            raise ValueError(f'{phase} exceeds CW or did not measure exactly one model gateway')
    times = [sample['timestamp_seconds'] for sample in samples]
    if times != sorted(set(times)) or times[-1] - times[0] < 60:
        raise ValueError(f'{phase} requires increasing sample times spanning at least 60 seconds')
    workers = {sample['live_workers'] for sample in samples}
    if len(workers) != 1 or (phase.startswith('active') and workers != {worker_limit}):
        raise ValueError(f'{phase} requires a fixed count of live workers, at CW for active phases')
    chat = {sample['live_chat'] for sample in samples}
    if len(chat) != 1 or (phase.startswith("idle") and (workers != {0} or chat != {0})):
        raise ValueError(f'{phase} inconsistent live work')
    summary = {field: max(sample[field] for sample in samples) for field in SAMPLE_FIELDS[1:]}
    summary['median_private'] = median(sample['private_bytes'] for sample in samples)
    return summary


def check_traffic(report):
    if report.get('traffic_kind') not in ('simulated', 'live'):
        raise ValueError('Identify whether the ten accounts are simulated or live')
    waves = report.get('waves')
    if not isinstance(waves, list) or len(waves) != 5:
        raise ValueError('Expected 1, 5 and three 10-user rounds')
    previous = -1
    threads = set()
    owners = set()
    for size, wave in zip((1, 5, 10, 10, 10), waves):
        if not isinstance(wave, list) or len(wave) != size:
            raise ValueError(f'Expected {size} users')
        people, starts, ends = set(), [], []
        for item in wave:
            if not isinstance(item, dict) or item.get('completed') is not True:
                raise ValueError('Every request needs completion evidence')
            user, thread = item.get('user'), item.get('thread')
            if not all(isinstance(key, str) and key.strip() for key in (user, thread)):
                raise ValueError('Missing pseudonymous identity or thread')
            if user in people or (user, thread) in threads:
                raise ValueError('Require distinct users and fresh conversations')
            people.add(user)
            threads.add((user, thread))
            starts.append(number(item, 'start_ms'))
            ends.append(number(item, 'end_ms'))
        if max(starts) >= min(ends) or min(starts) <= previous:
            raise ValueError('Overlap requests within a wave and drain between waves')
        if not owners <= people:
            raise ValueError('Repeat with the same users')
        owners, previous = people, max(ends)


def evaluate(report):
    if not isinstance(report, dict):
        raise ValueError('The measurement report must be an object')
    for field in EVIDENCE_FIELDS:
        value = report.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f'Missing {field}')
    cw = number(report, 'worker_limit', minimum=1)
    check_traffic(report)
    if number(report, 'peak_live_workers') != cw or number(report, 'peak_live_chat') > 7:
        raise ValueError('Reach CW and stay within worker limits')

    summaries, failures, diagnostics = {}, [], []
    for stage in ('idle', 'active'):
        rounds = [phase_summary(report, f'{stage}_{key}', cw) for key in ('before', 'repeat', 'after')]
        summaries[stage] = rounds
        if len({r['live_chat'] for r in rounds}) != 1:
            failures.append(f'{stage} samples have different chat concurrency')
        if stage == 'idle' and max(r['ram_bytes'] for r in rounds) >= IDLE_LIMIT_BYTES:
            failures.append('Idle deployment RAM is at or above 4 GB')
        for field in COUNT_FIELDS:
            if max(r[field] for r in rounds[1:]) > rounds[0][field]:
                failures.append(f'{stage} {field} increased after handling completed conversations')
        first, middle, last = rounds
        if first['median_private'] < middle['median_private'] < last['median_private']:
            baseline = first['median_private']
            growth = last['median_private'] - baseline
            findings = failures if growth * 100 > baseline * GROWTH_PERCENT else diagnostics
            findings.append(f'{stage} median private memory rose in both repeats '
                            f'(+{growth:,.0f} bytes, {growth / baseline:.2%} overall)')
        peak = max(r['ram_bytes'] for r in rounds[1:])
        if (peak - first['ram_bytes']) * 100 > first['ram_bytes'] * GROWTH_PERCENT:
            diagnostics.append(f'{stage} peak RAM rose by more than {GROWTH_PERCENT}%, compare cache and private memory')
    return {'passed': not failures, 'failures': failures, 'diagnostics': diagnostics,
            'traffic_kind': report['traffic_kind'], 'rounds': summaries}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    try:
        result = evaluate(json.loads(args.report.read_text(encoding='utf-8')))
    except (OSError, ValueError) as error:
        result = {'passed': False, 'failures': [str(error)]}
    print(json.dumps(result, indent=2))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
