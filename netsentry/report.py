"""Render findings as Markdown or JSON. Evidence is shown as-is from the input; no network lookups."""
import json
from collections import Counter

from .explain import explain

NOTE = ('Heuristic findings from the supplied data only. They are leads to verify, not proof of an attack '
        'or of who is responsible. Use only data you are authorized to analyze.')

# The cutoffs the detectors ship with. A test keeps these equal to the detector signatures, so the
# line the report prints cannot drift from what actually ran.
THRESHOLD_DEFAULTS = {
    'port_scans': {'min_ports': 15, 'window_seconds': 60},
    'auth_bursts': {'min_failures': 8, 'window_seconds': 300},
    'beaconing': {'min_events': 8, 'max_jitter': 0.1},
    'large_transfers': {'z_cutoff': 3.0, 'min_bytes': 10_000_000, 'min_sources': 4},
    'admin_exposure': {'min_sources': 3},
    'repeated_denies': {'min_denies': 10, 'window_seconds': 600},
}


def thresholds_text():
    """One line naming the cutoffs in force, so an absence of findings is interpretable."""
    d = THRESHOLD_DEFAULTS
    return '; '.join([
        f"port scan {d['port_scans']['min_ports']} ports in {d['port_scans']['window_seconds']}s",
        f"failed logins {d['auth_bursts']['min_failures']} in {d['auth_bursts']['window_seconds']}s",
        f"beaconing {d['beaconing']['min_events']} events at {d['beaconing']['max_jitter']:.0%} jitter or less",
        (f"large transfer {d['large_transfers']['z_cutoff']:.1f} SD above the average and "
         f"{d['large_transfers']['min_bytes'] // 1_000_000} MB, with "
         f"{d['large_transfers']['min_sources']}+ sources"),
        f"admin exposure {d['admin_exposure']['min_sources']}+ distinct sources",
        f"repeated denies {d['repeated_denies']['min_denies']} in {d['repeated_denies']['window_seconds']}s",
    ])


def window_text(window):
    since, until = window
    parts = ([f'from {since.isoformat()}'] if since else []) + ([f'until {until.isoformat()}'] if until else [])
    return '; '.join(parts)


def summary(flows, skipped, findings, reasons=None, window=None, skipped_checks=None):
    info = {'flows_analyzed': len(flows), 'rows_skipped': skipped, 'thresholds': thresholds_text(),
            'time_range': [flows[0].time.isoformat(), flows[-1].time.isoformat()] if flows else None,
            'findings_by_severity': dict(Counter(f.severity for f in findings))}
    if reasons:
        info['skip_reasons'] = dict(reasons)
    if window and (window[0] or window[1]):
        info['window'] = window_text(window)
    if skipped_checks:
        info['checks_skipped'] = list(skipped_checks)
    return info


def to_json(flows, skipped, findings, reasons=None, window=None, skipped_checks=None):
    return json.dumps({'note': NOTE,
                       'summary': summary(flows, skipped, findings, reasons, window, skipped_checks),
                       'findings': [{**vars(f), 'explanation': explain(f.kind)} for f in findings]}, indent=2)


def evidence_text(evidence):
    """Render evidence for Markdown: fold raw *_truncated flags into a readable note."""
    parts = []
    for key, value in evidence.items():
        if key.endswith('_truncated'):
            continue  # the flag is folded into its list below; never show raw True/False
        if isinstance(value, list) and evidence.get(f'{key}_truncated'):
            parts.append(f'{key}={value} (capped at {len(value)})')
        else:
            parts.append(f'{key}={value}')
    return ', '.join(parts)


def to_markdown(flows, skipped, findings, reasons=None, window=None, skipped_checks=None):
    info = summary(flows, skipped, findings, reasons, window, skipped_checks)
    skipped_text = str(skipped)
    if reasons:
        skipped_text += ' (' + ', '.join(f'{reason}: {count}' for reason, count in sorted(reasons.items())) + ')'
    lines = ['# NetSentry report', '', f'> {NOTE}', '',
             f"- Flows analyzed: **{info['flows_analyzed']}** (rows skipped as invalid: {skipped_text})",
             f"- Time range (UTC): {' to '.join(info['time_range']) if info['time_range'] else 'none'}",
             ]
    if 'window' in info:
        lines.append(f"- Window applied: only flows {info['window']}")
    lines += [
             '- Findings: ' + (', '.join(f'{n} {sev}' for sev, n in info['findings_by_severity'].items()) or 'none'),
             f"- Thresholds: {info['thresholds']}", '']
    if 'checks_skipped' in info:
        lines.insert(len(lines) - 1, '- Checks skipped: ' + '; '.join(info['checks_skipped']))
    if not findings:
        lines.append('No suspicious patterns matched the current thresholds. That does not prove the data is clean.')
    for number, finding in enumerate(findings, 1):
        why = explain(finding.kind)
        lines += [f'## {number}. [{finding.severity.upper()}] {finding.summary}', '',
                  f'- **What this is:** {why["what"]}', f'- **Why it matters:** {why["why_it_matters"]}',
                  f'- **Could be harmless if:** {why["possible_benign_causes"]}',
                  f'- **Suggested next step:** {why["suggested_next_step"]}',
                  '- **Evidence:** ' + evidence_text(finding.evidence), '']
    return '\n'.join(lines)
