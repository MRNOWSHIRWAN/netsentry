"""Heuristic detectors. Each returns Finding objects; thresholds are parameters, not secrets."""
from collections import defaultdict
from datetime import datetime, timezone
from dataclasses import dataclass, field
from statistics import mean, pstdev

CLEARTEXT_PORTS = {21: 'FTP', 23: 'Telnet', 69: 'TFTP', 110: 'POP3', 143: 'IMAP', 80: 'HTTP'}
RISKY_ADMIN_PORTS = {22: 'SSH', 3389: 'RDP', 445: 'SMB', 5900: 'VNC'}


@dataclass
class Finding:
    kind: str
    severity: str  # high, medium, low
    source: str
    summary: str
    evidence: dict = field(default_factory=dict)


def port_scans(flows, min_ports=15, window_seconds=60):
    """One source touching many distinct ports on a host within a short window.

    Port numbers are protocol-specific (53/tcp and 53/udp are different services),
    so TCP and UDP touches are counted separately."""
    findings, by_pair = [], defaultdict(list)
    for flow in flows:
        by_pair[(flow.src, flow.dst, flow.protocol)].append(flow)
    for (src, dst, proto), items in by_pair.items():
        start, best, best_start, best_end = 0, 0, 0, 0
        for end, flow in enumerate(items):
            while (flow.time - items[start].time).total_seconds() > window_seconds:
                start += 1
            count = len({f.port for f in items[start:end + 1]})
            if count > best:
                best, best_start, best_end = count, start, end
        if best >= min_ports:
            ports = sorted({f.port for f in items[best_start:best_end + 1]})
            # Name the ports so the next step ("which probed ports are exposed?") is answerable from the report.
            evidence = {'target': dst, 'protocol': proto, 'distinct_ports': best,
                        'first_seen': items[best_start].time.isoformat(),
                        'last_seen': items[best_end].time.isoformat(), 'ports': ports[:50]}
            if len(ports) > 50:
                evidence['ports_truncated'] = True
            findings.append(Finding('port_scan', 'high', src,
                                    f'{src} probed {best} distinct {proto} ports on {dst} within {window_seconds}s',
                                    evidence))
    return findings


def auth_bursts(flows, min_failures=8, window_seconds=300):
    """Many failed logins from one source; escalate if a success follows."""
    findings, by_src = [], defaultdict(list)
    for flow in flows:
        if flow.action in ('auth_fail', 'auth_ok'):
            by_src[flow.src].append(flow)
    for src, items in by_src.items():
        fails = [f for f in items if f.action == 'auth_fail']
        start, best, best_start, best_end = 0, 0, 0, 0
        for end, flow in enumerate(fails):
            while (flow.time - fails[start].time).total_seconds() > window_seconds:
                start += 1
            if end - start + 1 > best:
                best, best_start, best_end = end - start + 1, start, end
        if best >= min_failures:
            window_end = fails[best_end].time
            success = next((f for f in items if f.action == 'auth_ok' and f.time >= window_end), None)
            # Stamp the burst window so the report answers "when did this happen?" for the timeline.
            evidence = {'failures_in_window': best, 'success_followed': success is not None}
            if success is not None:
                # "Review the account that succeeded" is only actionable if the reader can find it.
                evidence['success_at'] = success.time.isoformat()
            evidence.update({'first_seen': fails[best_start].time.isoformat(),
                             'last_seen': fails[best_end].time.isoformat(),
                             'targets': sorted({f.dst for f in fails[best_start:best_end + 1]})})
            findings.append(Finding('auth_burst', 'high' if success else 'medium', src,
                                    f'{src} had {best} failed logins in {window_seconds}s' +
                                    (' and then a successful login' if success else ''),
                                    evidence))
    return findings


def cleartext_services(flows):
    """Allowed traffic to services that send credentials or data unencrypted."""
    seen = defaultdict(lambda: defaultdict(int))
    for flow in flows:
        if flow.action == 'allow' and flow.port in CLEARTEXT_PORTS:
            seen[(flow.dst, flow.port)][flow.src] += 1
    findings = []
    for (dst, port), sources in sorted(seen.items()):
        evidence = {'port': port, 'sources': sorted(sources)[:10]}
        if len(sources) > 10:
            evidence['sources_truncated'] = True
        findings.append(Finding('cleartext_service', 'low' if port == 80 else 'medium', dst,
                                f'{CLEARTEXT_PORTS[port]} (port {port}) on {dst} was used by {len(sources)} source(s)',
                                evidence))
    return findings


# A standard deviation needs a population to compare against; below this one host is always the outlier.
MIN_SOURCES = 4


def large_transfers(flows, z_cutoff=3.0, min_bytes=10_000_000):
    """Per-source outbound totals far above the typical source."""
    totals = defaultdict(int)
    for flow in flows:
        if flow.action == 'allow':
            totals[flow.src] += flow.bytes_out
    if len(totals) < MIN_SOURCES:
        return []
    values = list(totals.values())
    avg, spread = mean(values), pstdev(values)
    if spread == 0:
        return []
    return [Finding('large_transfer', 'medium', src,
                    f'{src} sent {size / 1e6:.1f} MB, {((size - avg) / spread):.1f} standard deviations above the average source',
                    {'bytes_out': size, 'average_bytes': int(avg)})
            for src, size in sorted(totals.items()) if size >= min_bytes and (size - avg) / spread >= z_cutoff]


def beaconing(flows, min_events=8, max_jitter=0.1):
    """Very regular connection timing from one source to one destination:port (possible automated check-in).

    TCP and UDP are grouped separately: interleaving the two would fake a
    steady rhythm (each at half the apparent interval) that neither has."""
    findings, groups = [], defaultdict(list)
    for flow in flows:
        if flow.action == 'allow':
            groups[(flow.src, flow.dst, flow.port, flow.protocol)].append(flow.time.timestamp())
    for (src, dst, port, proto), times in groups.items():
        if len(times) < min_events:
            continue
        gaps = [b - a for a, b in zip(times, times[1:])]
        gap_avg = mean(gaps)
        if gap_avg >= 5 and pstdev(gaps) / gap_avg <= max_jitter:
            # Stamp the first and last contact so the steady rhythm can be placed on a timeline.
            evidence = {'target': dst, 'port': port, 'protocol': proto,
                        'events': len(times), 'interval_seconds': round(gap_avg, 1),
                        'first_seen': datetime.fromtimestamp(times[0], timezone.utc).isoformat(),
                        'last_seen': datetime.fromtimestamp(times[-1], timezone.utc).isoformat()}
            findings.append(Finding('beaconing', 'medium', src,
                                    f'{src} contacted {dst}:{port}/{proto} {len(times)} times at a steady ~{gap_avg:.0f}s interval',
                                    evidence))
    return findings



def repeated_denies(flows, min_denies=10, window_seconds=600):
    """One source repeatedly blocked from the same destination:port and still retrying."""
    findings, groups = [], defaultdict(list)
    for flow in flows:
        if flow.action == 'deny':
            groups[(flow.src, flow.dst, flow.port, flow.protocol)].append(flow)
    for (src, dst, port, proto), items in groups.items():
        start, best, best_end = 0, 0, 0
        for end, flow in enumerate(items):
            while (flow.time - items[start].time).total_seconds() > window_seconds:
                start += 1
            if end - start + 1 > best:
                best, best_end = end - start + 1, end
        if best >= min_denies:
            findings.append(Finding('repeated_denies', 'medium', src,
                                    f'{src} was denied {best} times reaching {dst}:{port}/{proto} within {window_seconds}s and kept retrying',
                                    {'target': dst, 'port': port, 'protocol': proto, 'denies_in_window': best,
                                     'first_denied': items[best_end - best + 1].time.isoformat(),
                                     'last_denied': items[best_end].time.isoformat()}))
    return findings


def admin_exposure(flows, min_sources=3):
    """Remote-admin services (SSH, RDP, SMB, VNC) allowed from many distinct sources.

    Admin consoles are normally used by a small, known set of hosts, so a wide
    fan-in suggests the service is exposed more broadly than intended."""
    seen = defaultdict(set)
    for flow in flows:
        if flow.action == 'allow' and flow.port in RISKY_ADMIN_PORTS:
            seen[(flow.dst, flow.port, flow.protocol)].add(flow.src)
    findings = []
    for (dst, port, proto), sources in sorted(seen.items()):
        if len(sources) < min_sources:
            continue
        evidence = {'port': port, 'protocol': proto, 'distinct_sources': len(sources),
                    'sources': sorted(sources)[:10]}
        if len(sources) > 10:
            evidence['sources_truncated'] = True
        findings.append(Finding('admin_exposure', 'medium', dst,
                                f'{RISKY_ADMIN_PORTS[port]} (port {port}/{proto}) on {dst} was allowed from {len(sources)} distinct sources',
                                evidence))
    return findings


def skipped_checks(flows):
    """Checks that could not run on this data, with the reason.

    Reporting them keeps "no findings" from implying that every check actually ran."""
    allowed_sources = {flow.src for flow in flows if flow.action == 'allow'}
    if len(allowed_sources) < MIN_SOURCES:
        return [f'large transfer (needs {MIN_SOURCES}+ allowed sources, found {len(allowed_sources)})']
    return []


def run_all(flows):
    order = {'high': 0, 'medium': 1, 'low': 2}
    findings = (port_scans(flows) + auth_bursts(flows) + large_transfers(flows) + beaconing(flows)
              + cleartext_services(flows) + repeated_denies(flows) + admin_exposure(flows))
    return sorted(findings, key=lambda f: (order[f.severity], f.kind, f.source))
