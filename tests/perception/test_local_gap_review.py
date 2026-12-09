import json

from verdict.layer1_perception.local_gap_review import LocalFieldReviewer


def row(eid, data, host='ws-01', source='wazuh'):
    return {'event_id': eid, 'host': host, 'source': source, 'payload': json.dumps({'data': data})}


def win(provider, code, **fields):
    return {'win': {'system': {'providerName': provider, 'eventID': str(code)}, 'eventdata': fields}}


def process(eid, name, cmd, **kwargs):
    return row(eid, win('Microsoft-Windows-Sysmon', 1, image=name, commandLine=cmd), **kwargs)


def test_complete_observed_command_lines():
    gap = 'Command-line arguments of powershell.exe, cmd.exe and net.exe on ws-01'
    rows = [process('a', 'powershell.exe', 'present'), process('b', 'cmd.exe', 'present'),
            process('c', 'net.exe', 'present')]
    result = LocalFieldReviewer('ws-01', {}).review([gap], rows)[gap]
    assert result['status'] == 'field_request_satisfied'
    assert result['evidence_ids'] == ['a', 'b', 'c']


def test_wrong_host_and_missing_fields_do_not_close():
    gap = 'Command-line arguments of cmd.exe and net.exe on ws-01'
    rows = [process('a', 'cmd.exe', 'present'), process('b', 'net.exe', 'present', host='ws-02'),
            process('c', 'net.exe', '-', source='caldera')]
    assert LocalFieldReviewer('ws-01', {}).review([gap], rows)[gap]['status'] == 'partial'


def test_incomplete_command_line_does_not_close():
    gap = 'Command-line arguments of cmd.exe on ws-01'
    rows = [process('a', 'cmd.exe', 'present'), process('b', 'cmd.exe', '-')]
    assert LocalFieldReviewer('ws-01', {}).review([gap], rows)[gap]['status'] == 'partial'


def test_script_mixed_event_types_retained():
    gap = 'Content of the script_block events (E1-E2)'
    rows = [row('a', win('Microsoft-Windows-PowerShell', 4104, scriptBlockText='test', messageNumber='1', messageTotal='1')),
            row('b', win('Microsoft-Windows-PowerShell', 40961))]
    result = LocalFieldReviewer('ws-01', {'E1': 'a', 'E2': 'b'}).review([gap], rows)[gap]
    assert result['status'] == 'partial' and result['evidence_ids'] == ['a']


def test_network_and_authorization_never_implicitly_closed():
    gap = 'Destination IPs/domains for the DNS and port 1900 traffic'
    auth = 'Whether sandcat-red.exe is the expected CALDERA agent for this operation'
    rows = [row('a', {'dest_port': 53, 'dest_ip': '192.0.2.1', 'event_type': 'dns', 'dns': {'rrname': 'example.test'}}),
            row('b', {'dest_port': 1900, 'dest_ip': '192.0.2.2', 'event_type': 'alert'})]
    result = LocalFieldReviewer('ws-01', {}).review([gap, auth], rows)
    assert result[gap]['status'] == 'partial' and result[auth]['status'] == 'unreviewed'


def test_extra_semantic_condition_not_closed():
    gap = 'Command-line arguments of cmd.exe on ws-01 to prove malicious discovery'
    assert LocalFieldReviewer('ws-01', {}).review([gap], [process('a', 'cmd.exe', 'present')])[gap]['status'] == 'unreviewed'
