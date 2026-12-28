"""Check reported whole-deployment measurements for a Maple release."""

import argparse
import json
from pathlib import Path


IDLE_LIMIT_BYTES = 4_000_000_000
NOISE_FLOOR_BYTES = 64_000_000
COUNT_FIELDS = ('containers', 'local_services', 'database_connections')
SAMPLE_FIELDS = ('timestamp_seconds', 'ram_bytes', 'live_workers', 'model_gateways', *COUNT_FIELDS)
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
        if sample['live_workers'] > worker_limit or sample['model_gateways'] != 1:
            raise ValueError(f'{phase} exceeds CW or did not measure exactly one model gateway')
    times = [sample['timestamp_seconds'] for sample in samples]
    if times != sorted(set(times)) or times[-1] - times[0] < 60:
        raise ValueError(f'{phase} requires increasing sample times spanning at least 60 seconds')
    workers = {sample['live_workers'] for sample in samples}
    if len(workers) != 1 or (phase.startswith('active') and workers != {worker_limit}):
        raise ValueError(f'{phase} requires a fixed count of live workers, at CW for active phases')
    return {field: max(sample[field] for sample in samples)
            for field in ('ram_bytes', 'live_workers', *COUNT_FIELDS)}


def evaluate(report):
    if not isinstance(report, dict):
        raise ValueError('The measurement report must be an object')
    for field in EVIDENCE_FIELDS:
        value = report.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f'Missing {field}')
    cw = number(report, 'worker_limit', minimum=1)
    number(report, 'completed_thread_delta', minimum=10 * cw)
    if number(report, 'peak_live_workers') != cw:
        raise ValueError('The traffic burst must reach CW and never exceed it')

    summaries = {}
    failures = []
    for stage in ('idle', 'active'):
        before = phase_summary(report, f'{stage}_before', cw)
        after = phase_summary(report, f'{stage}_after', cw)
        summaries[stage] = {'before': before, 'after': after}
        if before['live_workers'] != after['live_workers']:
            failures.append(f'{stage} samples have different live worker counts')
        if stage == 'idle' and max(before['ram_bytes'], after['ram_bytes']) >= IDLE_LIMIT_BYTES:
            failures.append('Idle deployment RAM is at or above 4 GB')
        for field in COUNT_FIELDS:
            if after[field] > before[field]:
                failures.append(f'{stage} {field} increased after handling completed conversations')
        allowed_growth = max(NOISE_FLOOR_BYTES, before['ram_bytes'] // 20)
        if after['ram_bytes'] - before['ram_bytes'] > allowed_growth:
            failures.append(f'{stage} deployment RAM grew beyond the measurement allowance')
    return {'passed': not failures, 'failures': failures, 'peak_samples': summaries}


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
