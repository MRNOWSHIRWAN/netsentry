import argparse
from pathlib import Path
import sys

from . import __version__
from .detectors import run_all, skipped_checks
from .parser import filter_by_time, load_flows, parse_time
from .report import to_json, to_markdown


def main(argv=None):
    parser = argparse.ArgumentParser(prog='netsentry', description="Analyze authorized network flow data, flag suspicious patterns and explain them.")
    parser.add_argument('input', type=Path, help='CSV of flow records (see samples/sample_flows.csv)')
    parser.add_argument('--format', choices=('markdown', 'json'), default='markdown')
    parser.add_argument('--output', type=Path, help='write the report here instead of printing it')
    parser.add_argument('--fail-on', choices=('high', 'medium', 'low'),
                        help='exit with status 1 if a finding at this severity or above exists (for automation)')
    parser.add_argument('--since', help='only flows at or after this ISO date/time (UTC if no offset), e.g. 2026-10-01T09:30')
    parser.add_argument('--until', help='only flows at or before this ISO date/time')
    parser.add_argument('--version', action='version', version=__version__)
    args = parser.parse_args(argv)
    try:
        flows, skipped, reasons = load_flows(args.input)
        since = parse_time(args.since) if args.since else None
        until = parse_time(args.until) if args.until else None
        if since is not None and until is not None and since > until:
            raise ValueError('--since must not be after --until')
        flows = filter_by_time(flows, since, until)
        findings = run_all(flows)
        not_run = skipped_checks(flows)
        window = (since, until) if (since or until) else None
        text = (to_json if args.format == 'json' else to_markdown)(flows, skipped, findings, reasons, window, not_run)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        print(f'netsentry: cannot analyze input: {exc}', file=sys.stderr)
        return 2
    if args.output:
        if args.output.resolve() == args.input.resolve():
            print('netsentry: output must differ from the input file', file=sys.stderr)
            return 2
        try:
            args.output.write_text(text + '\n', encoding='utf-8')
        except OSError as exc:
            # The analysis worked; name the file that could not be written, or the reader goes
            # looking for a problem in the flow data that is not there.
            print(f'netsentry: cannot write report to {args.output}: {exc}', file=sys.stderr)
            return 2
        detail = ' (' + ', '.join(f'{r}: {c}' for r, c in sorted(reasons.items())) + ')' if reasons else ''
        print(f'Report saved to {args.output}: {len(findings)} finding(s), {skipped} row(s) skipped{detail}.')
    else:
        print(text)
    if args.fail_on:
        rank = {'high': 0, 'medium': 1, 'low': 2}
        tripped = [f for f in findings if rank[f.severity] <= rank[args.fail_on]]
        if tripped:
            # The exit code is what a pipeline sees; say in the log which findings caused it.
            # stderr keeps stdout clean so the report can still be piped.
            shown = '; '.join(f.summary for f in tripped[:3])
            more = f'; +{len(tripped) - 3} more' if len(tripped) > 3 else ''
            print(f'netsentry: {len(tripped)} finding(s) at {args.fail_on} or above: {shown}{more}',
                  file=sys.stderr)
            return 1
    return 0
