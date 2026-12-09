"""Conservative local field review. No inference about attacks or authorization."""

import re
from ipaddress import ip_address

from verdict.layer1_perception.query_tools import unpack_payload

_PROCESS = re.compile(
    r'command[- ]line arguments of ([\w., -]+) on ([\w.-]+)', re.IGNORECASE
)
_SCRIPT = re.compile(r'content of the script[_ -]block events \(E(\d+)-E(\d+)\)', re.IGNORECASE)
_NETWORK = re.compile(r'destination ips/domains for the dns and port (\d+) traffic', re.IGNORECASE)


def _present(value):
    return isinstance(value, str) and value.strip().casefold() not in {
        '', '-', 'n/a', 'null', 'none'
    }


def _address(value):
    try:
        return isinstance(value, str) and bool(ip_address(value))
    except ValueError:
        return False


def _basename(value):
    return value.replace('\\', '/').rsplit('/', 1)[-1].casefold() if isinstance(value, str) else ''


class LocalFieldReviewer:
    """Only a narrowly specified field request can be satisfied automatically.

    Review trusted, incident-associated raw records, not a new broad query.
    Results contain IDs and counts, never field values. Unknown questions stay open.
    """

    def __init__(self, initial_host, evidence_map):
        self.host = initial_host.casefold()
        self.evidence_map = dict(evidence_map)

    def review(self, gaps, rows):
        data = {
            row['event_id']: unpack_payload(row['payload']).get('data', {})
            for row in rows
            if row['source'] == 'wazuh' and row['host'].casefold() == self.host
        }
        return {gap: self._review(gap, data) for gap in gaps}

    @staticmethod
    def _result(status, refs=(), **details):
        return {'status': status, 'evidence_ids': sorted(set(refs)), **details}

    def _review(self, gap, data):
        if match := _PROCESS.fullmatch(gap.strip()):
            names = set(re.findall(r'[\w.-]+\.exe', match[1].casefold()))
            residual = re.sub(r'[\w.-]+\.exe|\band\b|[, ]', '', match[1].casefold())
            if not names or residual or match[2].casefold() != self.host:
                return self._result('unreviewed')
            counts = {name: {'observed': 0, 'available': 0} for name in sorted(names)}
            refs = []
            for eid, record in data.items():
                win = record.get('win', {})
                system, ev = win.get('system', {}), win.get('eventdata', {})
                if (system.get('providerName'), str(system.get('eventID'))) not in {
                    ('Microsoft-Windows-Sysmon', '1'), ('Microsoft-Windows-Security-Auditing', '4688')
                }:
                    continue
                name = _basename(ev.get('image') or ev.get('newProcessName'))
                if name in counts:
                    counts[name]['observed'] += 1
                    if _present(ev.get('commandLine')):
                        counts[name]['available'] += 1
                        refs.append(eid)
            complete = all(c['observed'] > 0 and c['available'] == c['observed'] for c in counts.values())
            return self._result('field_request_satisfied' if complete else 'partial' if refs else 'unavailable',
                                refs, coverage=counts, scope='observed incident process events only')
        if match := _SCRIPT.fullmatch(gap.strip()):
            start, end = int(match[1]), int(match[2])
            if not 1 <= start <= end <= 200:
                return self._result('unreviewed')
            refs, findings = [], {}
            for i in range(start, end + 1):
                label = f'E{i}'
                eid = self.evidence_map.get(label)
                win = data.get(eid, {}).get('win', {})
                system, ev = win.get('system', {}), win.get('eventdata', {})
                complete = (system.get('providerName') == 'Microsoft-Windows-PowerShell'
                            and str(system.get('eventID')) == '4104'
                            and _present(ev.get('scriptBlockText'))
                            and str(ev.get('messageNumber')) == str(ev.get('messageTotal')) == '1')
                findings[label] = {'event_type': str(system.get('eventID', 'unknown')),
                                   'complete_single_fragment': complete}
                if complete:
                    refs.append(eid)
            return self._result('field_request_satisfied' if len(refs) == len(findings) else 'partial' if refs else 'unavailable',
                                refs, coverage=findings, scope='explicit referenced events only')
        if match := _NETWORK.fullmatch(gap.strip()):
            port = match[1]
            if not 1 <= int(port) <= 65535 or port == '53':
                return self._result('unreviewed')
            refs, counts = [], {'dns_records': 0, 'dns_named': 0, 'port53_records': 0,
                               'port53_addressed': 0, 'other_port_records': 0, 'other_port_addressed': 0}
            for eid, record in data.items():
                target = str(record.get('dest_port'))
                if target not in {'53', port}:
                    continue
                key = 'port53' if target == '53' else 'other_port'
                counts[f'{key}_records'] += 1
                if _address(record.get('dest_ip')):
                    counts[f'{key}_addressed'] += 1
                    refs.append(eid)
                if target == '53' and record.get('event_type') == 'dns':
                    counts['dns_records'] += 1
                    dns = record.get('dns', {})
                    if _present(dns.get('rrname')) or any(
                        isinstance(q, dict) and _present(q.get('rrname')) for q in dns.get('queries', [])
                    ):
                        counts['dns_named'] += 1
                        refs.append(eid)
            # Do not assume that temporal network co-occurrence proves process attribution,
            # or that all non-DNS traffic can be assigned a domain name.
            return self._result('partial' if refs else 'unavailable', refs, coverage=counts,
                                scope='observed incident network fields; attribution unverified')
        return self._result('unreviewed', scope='requires trusted semantic or analyst assessment')
