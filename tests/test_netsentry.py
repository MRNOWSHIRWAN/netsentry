import csv
import inspect
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from netsentry import cli, detectors, explain, parser, report
from netsentry.parser import Flow

T0 = datetime(2026, 10, 1, 9, 0, tzinfo=timezone.utc)
SAMPLE = Path(__file__).resolve().parent.parent / 'samples' / 'sample_flows.csv'
SAMPLE_REPORT = SAMPLE.parent / 'sample_report.md'


def flow(sec, src='192.0.2.1', dst='192.0.2.9', port=443, size=100, action='allow', proto='tcp'):
    return Flow(T0 + timedelta(seconds=sec), src, dst, port, proto, size, action)


class DetectorTests(unittest.TestCase):
    def test_port_scan_reports_the_full_scan_size(self):
        found = detectors.port_scans([flow(i, port=i + 1) for i in range(40)])
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence['distinct_ports'], 40)
        self.assertEqual(found[0].evidence['ports'], list(range(1, 41)))
        self.assertNotIn('ports_truncated', found[0].evidence)

    def test_port_scan_port_list_is_capped_for_huge_scans(self):
        evidence = detectors.port_scans([flow(i, port=i + 1) for i in range(60)])[0].evidence
        self.assertEqual((evidence['distinct_ports'], len(evidence['ports']), evidence['ports_truncated']), (60, 50, True))

    def test_port_scan_counts_tcp_and_udp_separately(self):
        mixed = [flow(i, port=i + 1) for i in range(8)] + [flow(i, port=i + 1, proto='udp') for i in range(8)]
        self.assertEqual(detectors.port_scans(mixed), [])
        found = detectors.port_scans(mixed + [flow(i + 8, port=i + 9) for i in range(8)])
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].evidence['protocol'], found[0].evidence['distinct_ports']), ('tcp', 16))

    def test_slow_port_touches_are_not_a_scan(self):
        self.assertEqual(detectors.port_scans([flow(i * 30, port=i + 1) for i in range(40)]), [])

    def test_auth_burst_escalates_when_a_success_follows(self):
        fails = [flow(i, action='auth_fail', port=22) for i in range(10)]
        self.assertEqual(detectors.auth_bursts(fails)[0].severity, 'medium')
        self.assertEqual(detectors.auth_bursts(fails + [flow(20, action='auth_ok', port=22)])[0].severity, 'high')
        self.assertEqual(detectors.auth_bursts(fails[:5]), [])

    def test_auth_burst_evidence_stamps_the_window(self):
        fails = [flow(i, action='auth_fail', port=22) for i in range(10)]
        evidence = detectors.auth_bursts(fails)[0].evidence
        self.assertEqual(evidence['first_seen'], T0.isoformat())
        self.assertEqual(evidence['last_seen'], (T0 + timedelta(seconds=9)).isoformat())

    def test_auth_burst_evidence_lists_the_target_hosts(self):
        fails = [flow(i, action='auth_fail', port=22, dst='192.0.2.9' if i % 2 else '192.0.2.10') for i in range(10)]
        evidence = detectors.auth_bursts(fails)[0].evidence
        self.assertEqual(evidence['targets'], ['192.0.2.10', '192.0.2.9'])

    def test_auth_burst_stamps_when_the_success_came(self):
        # "Review the account that succeeded" is only actionable with a time to look up.
        fails = [flow(i, action='auth_fail', port=22) for i in range(10)]
        evidence = detectors.auth_bursts(fails + [flow(20, action='auth_ok', port=22)])[0].evidence
        self.assertTrue(evidence['success_followed'])
        self.assertEqual(evidence['success_at'], (T0 + timedelta(seconds=20)).isoformat())
        self.assertNotIn('success_at', detectors.auth_bursts(fails)[0].evidence)

    def test_success_before_the_failures_does_not_escalate(self):
        rows = [flow(0, action='auth_ok', port=22)] + [flow(10 + i, action='auth_fail', port=22) for i in range(10)]
        self.assertEqual(detectors.auth_bursts(rows)[0].severity, 'medium')

    def test_beaconing_needs_regular_timing(self):
        regular = [flow(i * 60, port=8443) for i in range(10)]
        irregular = [flow(t, port=8443) for t in (0, 7, 100, 130, 400, 410, 900, 1500, 1520, 3000)]
        self.assertEqual(len(detectors.beaconing(regular)), 1)
        self.assertEqual(detectors.beaconing(irregular), [])

    def test_beaconing_ignores_sub_five_second_intervals(self):
        rapid = [flow(i * 2, port=8443) for i in range(10)]
        self.assertEqual(detectors.beaconing(rapid), [])

    def test_beaconing_evidence_stamps_first_and_last_contact(self):
        regular = [flow(i * 60, port=8443) for i in range(10)]
        evidence = detectors.beaconing(regular)[0].evidence
        self.assertEqual(evidence['first_seen'], T0.isoformat())
        self.assertEqual(evidence['last_seen'], (T0 + timedelta(seconds=540)).isoformat())

    def test_beaconing_counts_protocols_separately(self):
        mixed = ([flow(i * 60, port=8443) for i in range(7)]
                 + [flow(i * 60 + 30, port=8443, proto='udp') for i in range(7)])
        self.assertEqual(detectors.beaconing(mixed), [])  # interleaved, not steady per protocol
        found = detectors.beaconing(mixed + [flow(i * 60, src='192.0.2.5', port=8443) for i in range(9)])
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].evidence['protocol'], found[0].evidence['events']), ('tcp', 9))

    def test_cleartext_only_counts_allowed_traffic(self):
        self.assertEqual(len(detectors.cleartext_services([flow(0, port=23)])), 1)
        self.assertEqual(detectors.cleartext_services([flow(0, port=23, action='deny')]), [])

    def test_port_scan_evidence_stamps_first_and_last_touch(self):
        found = detectors.port_scans([flow(i, port=i + 1) for i in range(40)])
        self.assertEqual(found[0].evidence['first_seen'], T0.isoformat())
        self.assertEqual(found[0].evidence['last_seen'], (T0 + timedelta(seconds=39)).isoformat())

    def test_repeated_denies_evidence_stamps_first_and_last(self):
        rows = [flow(i * 30, action='deny', port=443) for i in range(12)]
        evidence = detectors.repeated_denies(rows)[0].evidence
        self.assertEqual(evidence['first_denied'], T0.isoformat())
        self.assertEqual(evidence['last_denied'], (T0 + timedelta(seconds=330)).isoformat())

    def test_repeated_denies_flag_persistent_retries(self):
        rows = [flow(i * 30, action='deny', port=443) for i in range(12)]
        found = detectors.repeated_denies(rows)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].kind, 'repeated_denies')
        self.assertEqual(found[0].severity, 'medium')
        self.assertEqual(found[0].evidence['denies_in_window'], 12)
        text = report.to_markdown(rows, 0, found)
        self.assertIn('Suggested next step', text)

    def test_repeated_denies_counts_protocols_separately(self):
        mixed = ([flow(i * 30, action='deny', port=443) for i in range(6)]
                 + [flow(i * 30, action='deny', port=443, proto='udp') for i in range(6)])
        self.assertEqual(detectors.repeated_denies(mixed), [])  # 6 tcp + 6 udp: neither side persists alone

    def test_repeated_denies_needs_volume_on_one_target_in_one_window(self):
        sparse = [flow(i * 120, action='deny', port=443) for i in range(12)]
        few = [flow(i * 30, action='deny', port=443) for i in range(9)]
        split_ports = [flow(i * 30, action='deny', port=443 + (i % 2)) for i in range(12)]
        allowed = [flow(i * 30, action='allow', port=443) for i in range(12)]
        self.assertEqual(detectors.repeated_denies(sparse), [])
        self.assertEqual(detectors.repeated_denies(few), [])
        self.assertEqual(detectors.repeated_denies(split_ports), [])
        self.assertEqual(detectors.repeated_denies(allowed), [])

    def test_large_transfer_needs_an_outlier_and_enough_sources(self):
        rows = [flow(i, src=f'192.0.2.{i + 1}', size=1000) for i in range(10)] + [flow(50, src='192.0.2.99', size=500_000_000)]
        self.assertEqual([f.source for f in detectors.large_transfers(rows)], ['192.0.2.99'])
        self.assertEqual(detectors.large_transfers(rows[:2]), [])

    def test_large_transfer_counts_only_allowed_traffic(self):
        rows = [flow(i, src=f'192.0.2.{i + 1}', size=1000) for i in range(10)]
        rows += [flow(50, src='192.0.2.99', size=500_000_000, action='deny')]
        self.assertEqual(detectors.large_transfers(rows), [])

    def test_large_transfer_ignores_small_volume_outliers(self):
        # A 9 MB source dwarfs 100-byte peers but stays under the 10 MB floor.
        rows = [flow(i, src=f'192.0.2.{i + 1}', size=100) for i in range(10)] + [flow(50, src='192.0.2.99', size=9_000_000)]
        self.assertEqual(detectors.large_transfers(rows), [])

    def test_cleartext_http_is_low_severity_other_services_medium(self):
        self.assertEqual(detectors.cleartext_services([flow(0, port=80)])[0].severity, 'low')
        self.assertEqual(detectors.cleartext_services([flow(0, port=23)])[0].severity, 'medium')

    def test_every_detector_kind_has_an_explanation(self):
        # A finding kind missing from the table would crash the report with a KeyError.
        flows, _, _ = parser.load_flows(SAMPLE)
        kinds = {finding.kind for finding in detectors.run_all(flows)}
        self.assertEqual(kinds, set(explain.EXPLANATIONS))
        for entry in explain.EXPLANATIONS.values():
            for part in entry:
                self.assertTrue(part.strip())


    def test_admin_exposure_flags_many_distinct_sources(self):
        flows = [flow(s, src=f'192.0.2.{n}', dst='192.0.2.9', port=22) for s, n in enumerate((1, 2, 3))]
        finding = detectors.admin_exposure(flows)[0]
        self.assertEqual(finding.kind, 'admin_exposure')
        self.assertEqual(finding.severity, 'medium')
        self.assertEqual(finding.evidence['distinct_sources'], 3)

    def test_admin_exposure_needs_several_distinct_sources(self):
        flows = [flow(s, src=f'192.0.2.{n}', port=22) for s, n in enumerate((1, 2))]
        flows += [flow(s + 2, src='192.0.2.1', port=443) for s in range(3)]
        self.assertEqual(detectors.admin_exposure(flows), [])

    def test_admin_exposure_counts_only_allowed_traffic(self):
        flows = [flow(s, src=f'192.0.2.{n}', port=3389, action='deny') for s, n in enumerate((1, 2, 3))]
        self.assertEqual(detectors.admin_exposure(flows), [])

    def test_admin_exposure_counts_protocols_separately(self):
        flows = [flow(s, src=f'192.0.2.{n}', port=445) for s, n in enumerate((1, 2, 3))]
        flows += [flow(s + 10, src=f'192.0.2.{n}', port=445, proto='udp') for s, n in enumerate((4, 5, 6))]
        protocols = sorted(f.evidence['protocol'] for f in detectors.admin_exposure(flows))
        self.assertEqual(protocols, ['tcp', 'udp'])

    def test_cleartext_marks_a_truncated_source_list(self):
        many = [flow(s, src=f'192.0.2.{n}', dst='192.0.2.9', port=23) for s, n in enumerate(range(1, 13))]
        evidence = detectors.cleartext_services(many)[0].evidence
        self.assertEqual(len(evidence['sources']), 10)
        self.assertTrue(evidence['sources_truncated'])
        few = [flow(s, src=f'192.0.2.{n}', dst='192.0.2.9', port=23) for s, n in enumerate((1, 2))]
        self.assertNotIn('sources_truncated', detectors.cleartext_services(few)[0].evidence)

    def test_admin_exposure_is_explained_in_reports(self):
        flows = [flow(s, src=f'192.0.2.{n}', dst='192.0.2.9', port=5900) for s, n in enumerate((1, 2, 3))]
        findings = detectors.run_all(flows)
        self.assertEqual([f.kind for f in findings], ['admin_exposure'])
        text = report.to_markdown(flows, 0, findings)
        self.assertIn('remote-administration service', text)
        self.assertIn('Suggested next step', text)


class ParserTests(unittest.TestCase):
    def write(self, folder, lines):
        path = Path(folder) / 'f.csv'
        path.write_text('\n'.join(lines) + '\n')
        return path

    HEADER = 'timestamp,src_ip,dst_ip,dst_port,protocol,bytes_out,action'

    def test_bad_rows_are_counted_and_skipped(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, [self.HEADER,
                '2026-10-01T09:00:00Z,192.0.2.1,192.0.2.2,443,tcp,10,allow',
                'garbage,not-an-ip,192.0.2.2,443,tcp,10,allow',
                '2026-10-01T09:00:01Z,192.0.2.1,192.0.2.2,99999,tcp,10,allow',
                '2026-10-01T09:00:02Z,192.0.2.1,192.0.2.2,443,tcp,-5,allow',
                '2026-10-01T09:00:03Z,192.0.2.1,192.0.2.2,443,tcp,10,hack'])
            flows, skipped, reasons = parser.load_flows(path)
            self.assertEqual((len(flows), skipped), (1, 4))
            self.assertEqual(reasons, {'bad IP address': 1, 'port or byte count out of range': 2, 'unknown action': 1})

    def test_filter_by_time_keeps_the_requested_window(self):
        rows = [flow(i * 3600) for i in range(10)]  # 09:00 through 18:00 UTC
        kept = parser.filter_by_time(rows, parser.parse_time('2026-10-01T12:00'), parser.parse_time('2026-10-01T15:00'))
        self.assertEqual([f.time.hour for f in kept], [12, 13, 14, 15])
        self.assertEqual(parser.filter_by_time(rows), rows)

    def test_missing_columns_and_limits_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, 'missing columns'):
                parser.load_flows(self.write(folder, ['timestamp,src_ip', 'x,y']))
            path = self.write(folder, [self.HEADER] + ['2026-10-01T09:00:00Z,192.0.2.1,192.0.2.2,443,tcp,1,allow'] * 3)
            original = parser.MAX_ROWS
            parser.MAX_ROWS = 2
            try:
                with self.assertRaisesRegex(ValueError, 'rows'):
                    parser.load_flows(path)
            finally:
                parser.MAX_ROWS = original

    def test_truncated_and_empty_cells_are_named_as_missing_values(self):
        # A short line or an empty cell is a different problem from a mistyped value.
        with tempfile.TemporaryDirectory() as folder:
            short = self.write(folder, [self.HEADER,
                                        '2026-10-01T09:00:00Z,192.0.2.1,192.0.2.2,443,tcp,100,allow',
                                        '2026-10-01T09:00:05Z,192.0.2.3'])
            flows, skipped, reasons = parser.load_flows(short)
            self.assertEqual((len(flows), skipped, reasons), (1, 1, {'missing value(s)': 1}))
            blank = self.write(folder, [self.HEADER,
                                        '2026-10-01T09:00:00Z,192.0.2.1,192.0.2.2,443,tcp,,allow'])
            flows, skipped, reasons = parser.load_flows(blank)
            self.assertEqual((flows, skipped, reasons), ([], 1, {'missing value(s)': 1}))

    def test_input_size_limit_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, [self.HEADER] + ['2026-10-01T09:00:00Z,192.0.2.1,192.0.2.2,443,tcp,1,allow'] * 3)
            original = parser.MAX_BYTES
            parser.MAX_BYTES = 10
            try:
                with self.assertRaisesRegex(ValueError, 'input exceeds'):
                    parser.load_flows(path)
            finally:
                parser.MAX_BYTES = original

    def test_since_accepts_an_offset_and_compares_instants(self):
        # 09:00+05:30 is 03:30 UTC; a window opened at 09:00:10+05:30 keeps only the later row.
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, [self.HEADER,
                '2026-10-01T09:00:00+05:30,192.0.2.1,192.0.2.9,23,tcp,100,allow',
                '2026-10-01T09:00:30+05:30,192.0.2.1,192.0.2.9,22,tcp,100,allow'])
            flows, _, _ = parser.load_flows(path)
            since = parser.parse_time('2026-10-01T09:00:10+05:30')
            self.assertEqual(len(parser.filter_by_time(flows, since)), 1)

    def test_common_export_variants_are_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'excel-export.csv'
            path.write_bytes(('\ufeffTimestamp, SRC_IP ,Dst_Ip,dst_port,Protocol,bytes_out,ACTION\n'
                              '2026-10-01T09:00:00Z,192.0.2.1,192.0.2.2,443,TCP,10,ALLOW\n').encode('utf-8'))
            flows, skipped, reasons = parser.load_flows(path)
            self.assertEqual((len(flows), skipped), (1, 0))
            self.assertEqual(reasons, {})
            self.assertEqual((flows[0].src, flows[0].protocol, flows[0].action), ('192.0.2.1', 'tcp', 'allow'))

    def test_naive_timestamps_are_treated_as_utc_and_sorted(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, [self.HEADER,
                '2026-10-01T09:00:05,192.0.2.1,192.0.2.2,443,tcp,1,allow',
                '2026-10-01T09:00:01,192.0.2.1,192.0.2.2,443,tcp,1,allow'])
            flows, _, _ = parser.load_flows(path)
            self.assertLess(flows[0].time, flows[1].time)
            self.assertEqual(flows[0].time.tzinfo, timezone.utc)


class EndToEndTests(unittest.TestCase):
    def test_sample_csv_matches_its_generator(self):
        # The sample visitors download must stay byte-identical to make_sample.py output.
        script = SAMPLE.parent / 'make_sample.py'
        result = subprocess.run([sys.executable, str(script)], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode('utf-8', errors='replace'))
        self.assertEqual(result.stdout, SAMPLE.read_bytes())

    def test_offsets_are_normalized_to_utc_for_display(self):
        # The report heading says UTC, so a row exported with +05:30 must not print its own offset.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'f.csv'
            path.write_text('\n'.join([
                'timestamp,src_ip,dst_ip,dst_port,protocol,bytes_out,action',
                '2026-10-01T09:00:00+05:30,192.0.2.1,192.0.2.9,23,tcp,100,allow',
                '2026-10-01T09:00:30+05:30,192.0.2.1,192.0.2.9,22,tcp,100,allow']) + '\n')
            flows, skipped, reasons = parser.load_flows(path)
            self.assertEqual(flows[0].time.isoformat(), '2026-10-01T03:30:00+00:00')
            text = report.to_markdown(flows, skipped, detectors.run_all(flows), reasons)
            self.assertIn('Time range (UTC): 2026-10-01T03:30:00+00:00 to 2026-10-01T03:30:30+00:00', text)
            self.assertNotIn('+05:30', text)

    def test_report_says_when_a_check_could_not_run(self):
        # Three allowed sources: the large-transfer check needs four, so "no findings" must not
        # read as "every check ran and found nothing".
        rows = [flow(0, src='192.0.2.1', size=900_000_000), flow(5, src='192.0.2.2'), flow(9, src='192.0.2.3')]
        self.assertEqual(detectors.large_transfers(rows), [])
        reason = ['large transfer (needs 4+ allowed sources, found 3)']
        self.assertEqual(detectors.skipped_checks(rows), reason)
        text = report.to_markdown(rows, 0, detectors.run_all(rows), None, None, reason)
        self.assertIn('- Checks skipped: large transfer (needs 4+ allowed sources, found 3)', text)
        data = json.loads(report.to_json(rows, 0, detectors.run_all(rows), None, None, reason))
        self.assertEqual(data['summary']['checks_skipped'], reason)
        # With enough sources the check runs, so nothing is reported as skipped.
        wide = [flow(i, src=f'192.0.2.{i + 1}') for i in range(4)]
        self.assertEqual(detectors.skipped_checks(wide), [])
        self.assertNotIn('Checks skipped', report.to_markdown(wide, 0, detectors.run_all(wide)))

    def test_cli_reports_a_check_it_could_not_run(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'f.csv'
            path.write_text('\n'.join([
                'timestamp,src_ip,dst_ip,dst_port,protocol,bytes_out,action',
                '2026-10-01T09:00:00+00:00,192.0.2.1,198.51.100.9,443,tcp,900000000,allow',
                '2026-10-01T09:00:05+00:00,192.0.2.2,198.51.100.9,443,tcp,1000,allow',
                '2026-10-01T09:00:09+00:00,192.0.2.3,198.51.100.9,443,tcp,1000,allow']) + '\n')
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(cli.main([str(path)]), 0)
            self.assertIn('Checks skipped: large transfer (needs 4+ allowed sources, found 3)', out.getvalue())

    def test_report_thresholds_match_the_detector_defaults(self):
        # The report prints these numbers, so they have to be the ones the detectors actually use.
        for name, expected in report.THRESHOLD_DEFAULTS.items():
            params = inspect.signature(getattr(detectors, name)).parameters
            for key, value in expected.items():
                if key == 'min_sources' and name == 'large_transfers':
                    self.assertEqual(detectors.MIN_SOURCES, value)
                else:
                    self.assertEqual(params[key].default, value, f'{name}.{key}')

    def test_sample_report_matches_the_renderer(self):
        # The README links samples/sample_report.md as the example visitors read; keep it exact.
        flows, skipped, reasons = parser.load_flows(SAMPLE)
        text = report.to_markdown(flows, skipped, detectors.run_all(flows), reasons)
        self.assertEqual(text, SAMPLE_REPORT.read_text())

    def test_sample_data_produces_each_expected_finding(self):
        flows, skipped, _ = parser.load_flows(SAMPLE)
        kinds = sorted(f.kind for f in detectors.run_all(flows))
        self.assertEqual(kinds, ['admin_exposure', 'auth_burst', 'beaconing', 'cleartext_service', 'large_transfer', 'port_scan', 'repeated_denies'])
        self.assertEqual(skipped, 0)

    def test_skip_reasons_appear_in_both_report_formats(self):
        rows = [flow(0), flow(1)]
        reasons = {'bad IP address': 2, 'unknown action': 1}
        text = report.to_markdown(rows, 3, [], reasons)
        self.assertIn('rows skipped as invalid: 3 (bad IP address: 2, unknown action: 1)', text)
        data = json.loads(report.to_json(rows, 3, [], reasons))
        self.assertEqual(data['summary']['skip_reasons'], reasons)
        self.assertNotIn('skip_reasons', json.loads(report.to_json(rows, 0, []))['summary'])

    def test_markdown_folds_truncation_flags_into_a_note(self):
        many = [flow(s, src=f'192.0.2.{n}', dst='192.0.2.9', port=23) for s, n in enumerate(range(1, 13))]
        text = report.to_markdown(many, 0, detectors.cleartext_services(many))
        self.assertIn('(capped at 10)', text)
        self.assertNotIn('sources_truncated', text)
        # JSON keeps the machine-readable flag; only the Markdown rendering folds it.
        data = json.loads(report.to_json(many, 0, detectors.cleartext_services(many)))
        self.assertTrue(data['findings'][0]['evidence']['sources_truncated'])
        few = [flow(s, src=f'192.0.2.{n}', dst='192.0.2.9', port=23) for s, n in enumerate((1, 2))]
        self.assertNotIn('capped', report.to_markdown(few, 0, detectors.cleartext_services(few)))

    def test_markdown_and_json_reports_explain_findings(self):
        flows, skipped, _ = parser.load_flows(SAMPLE)
        findings = detectors.run_all(flows)
        text = report.to_markdown(flows, skipped, findings)
        self.assertIn('Suggested next step', text)
        self.assertIn('not proof of an attack', text)
        data = json.loads(report.to_json(flows, skipped, findings))
        self.assertEqual(data['summary']['flows_analyzed'], len(flows))
        self.assertTrue(all('explanation' in item for item in data['findings']))

    def test_empty_data_reports_no_findings_without_claiming_clean(self):
        self.assertIn('does not prove', report.to_markdown([], 0, []))

    def test_report_notes_the_applied_time_window(self):
        rows = [flow(0), flow(60)]
        both = (T0, T0 + timedelta(hours=1))
        text = report.to_markdown(rows, 0, [], window=both)
        self.assertIn(f'- Window applied: only flows from {T0.isoformat()}; until {(T0 + timedelta(hours=1)).isoformat()}', text)
        data = json.loads(report.to_json(rows, 0, [], window=both))
        self.assertEqual(data['summary']['window'], f'from {T0.isoformat()}; until {(T0 + timedelta(hours=1)).isoformat()}')
        only_since = report.to_markdown(rows, 0, [], window=(T0, None))
        self.assertIn(f'only flows from {T0.isoformat()}', only_since)
        self.assertNotIn('until', only_since)
        self.assertNotIn('Window applied', report.to_markdown(rows, 0, []))
        self.assertNotIn('window', json.loads(report.to_json(rows, 0, []))['summary'])

    def test_cli_report_marks_the_filtered_window(self):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main([str(SAMPLE), '--since', '2026-10-01', '--format', 'json']), 0)
        self.assertIn('from 2026-10-01T00:00:00+00:00', json.loads(out.getvalue())['summary']['window'])
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main([str(SAMPLE)]), 0)
        self.assertNotIn('Window applied', out.getvalue())

    def test_cli_since_until_filters_and_validates(self):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main([str(SAMPLE), '--since', '2026-10-02']), 0)  # after all sample data
        self.assertIn('Flows analyzed: **0**', out.getvalue())
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main([str(SAMPLE), '--since', '2026-10-02', '--until', '2026-10-01']), 2)
        self.assertIn('must not be after', err.getvalue())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main([str(SAMPLE), '--since', 'not-a-date']), 2)

    def test_fail_on_names_the_findings_that_tripped_it(self):
        # In a pipeline the exit code is all the log shows, so say which findings caused it.
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'r.md'
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                self.assertEqual(cli.main([str(SAMPLE), '--output', str(out), '--fail-on', 'high']), 1)
            self.assertIn('2 finding(s) at high or above', err.getvalue())
            self.assertIn('failed logins', err.getvalue())
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                self.assertEqual(cli.main([str(SAMPLE), '--output', str(out), '--fail-on', 'low']), 1)
            self.assertIn('7 finding(s) at low or above', err.getvalue())
            self.assertIn('+4 more', err.getvalue())
            # stdout stays clean so the report can still be piped to another tool.
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main([str(SAMPLE), '--fail-on', 'high']), 1)
            self.assertTrue(stdout.getvalue().startswith('# NetSentry report'))

    def test_cli_exit_codes_and_output_protection(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'r.md'
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main([str(SAMPLE), '--output', str(out)]), 0)
                self.assertEqual(cli.main([str(SAMPLE), '--fail-on', 'high']), 1)
            self.assertIn('NetSentry report', out.read_text())
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main([str(SAMPLE), '--output', str(SAMPLE)]), 2)
                self.assertEqual(cli.main([str(Path(folder) / 'missing.csv')]), 2)
            self.assertIn('netsentry:', err.getvalue())
            self.assertGreater(SAMPLE.stat().st_size, 1000)  # the input was not overwritten

    def test_cli_names_the_output_when_the_report_cannot_be_written(self):
        # The analysis worked, so blaming the input sends the reader hunting for bad flow data.
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'missing-folder' / 'report.md'
            stdout, err = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(err):
                self.assertEqual(cli.main([str(SAMPLE), '--output', str(out)]), 2)
            self.assertIn(f'netsentry: cannot write report to {out}', err.getvalue())
            self.assertNotIn('cannot analyze input', err.getvalue())
            self.assertEqual(stdout.getvalue(), '')
            self.assertFalse(out.exists())
            # A failed write stays a failure even when --fail-on would also have tripped.
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main([str(SAMPLE), '--output', str(out), '--fail-on', 'low']), 2)
            # Input problems still name the input.
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main([str(Path(folder) / 'missing.csv')]), 2)
            self.assertIn('cannot analyze input', err.getvalue())


if __name__ == '__main__':
    unittest.main()
