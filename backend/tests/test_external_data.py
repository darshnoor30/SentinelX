import hashlib
import pytest
from sentinelx.external_data import records,normalize,Unsupported
from sentinelx.models import EventInput
from sentinelx.rules import detect_all
from sentinelx.detection import investigate
from sentinelx.lab import BASELINE
from sentinelx.validation import corpus
from sentinelx.store import Store,canonical


def test_missing_fields_are_not_fabricated(tmp_path):
    raw=b'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><TimeCreated SystemTime="2026-01-01T00:00:00Z"/><EventRecordID>1</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>host</Computer></System><EventData><Data Name="Image">powershell.exe</Data><Data Name="CommandLine">powershell -enc AAAA</Data></EventData></Event>'
    event,origin=normalize(raw,'test.log',hashlib.sha256(raw).hexdigest(),0)
    assert event['user'] is None and event['source_ip'] is None
    store=Store('sqlite:///'+str(tmp_path/'evidence.db'));eid=store.ingest(canonical(event),'test')['id']
    events=store.events('production');findings=detect_all(events,BASELINE)
    assessment=investigate(findings[0],events)
    assert assessment['attack_dna']['execution']['status']=='OBSERVED'
    assert all(n['type'] not in {'user','ip'} for n in assessment['graph']['nodes'])
    assert store.verify()['valid'] and events[0]['evidence_id']==eid


def test_auth_missing_ip_is_rejected():
    event={**corpus()[0]['events'][0],'source_ip':None}
    with pytest.raises(ValueError):EventInput.model_validate(event)


def test_xml_entities_and_malformed_records_are_rejected():
    for raw in (b'<!DOCTYPE Event [<!ENTITY x "bad">]><Event>&x;</Event>',b'<Event>broken</Event>'):
        with pytest.raises(Unsupported):normalize(raw,'bad.xml','0'*64,0)


def test_offsets_cover_exact_records_and_retain_unparsed_fragments():
    raw=b'  <Event>a</Event>\r\ngarbage<Event>b</Event>\n'
    found=list(records(raw,True))
    assert [data for offset,data in found]==[b'<Event>a</Event>',b'\r\ngarbage',b'<Event>b</Event>']
    assert all(raw[offset:offset+len(data)]==data for offset,data in found)


def test_vpc_preserves_missing_user_and_rejected_flow_disposition():
    raw=b'2 123 eni-1 10.0.0.1 8.8.8.8 5555 443 6 2 104857600 1697608042 1697608070 REJECT OK\n'
    event,origin=normalize(raw,'vpc.log',hashlib.sha256(raw).hexdigest(),0)
    assert event['user'] is None and event['metadata']['disposition']=='REJECT'
    assert not detect_all([{**event,'evidence_id':'test'}],BASELINE)


@pytest.mark.parametrize('scenario,dimension',[('long_label_dns','command_and_control'),('large_external_transfer','exfiltration'),('privilege_change','privilege_escalation')])
def test_behavior_does_not_establish_attack_stage(scenario,dimension):
    source=next(s for s in corpus() if s['name']==scenario)
    events=[{**e,'evidence_id':str(i)} for i,e in enumerate(source['events'])]
    for finding in detect_all(events,BASELINE):
        assessment=investigate(finding,events)
        assert assessment['attack_dna'][dimension]['status']=='UNKNOWN'
        assert assessment['observed_behaviors']
