"""Verify originals, normalize with provenance, then report scenario-level coverage.

This is not an event-labelled precision/recall benchmark. No records are imported
into an operating SentinelX database. Output directory must be new.
"""
import argparse,collections,hashlib,json,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from sentinelx.external_data import records,normalize,VERSION
from sentinelx.rules import detect_all
from sentinelx.lab import BASELINE


def sha(data):return hashlib.sha256(data).hexdigest()


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--dataset',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();root=args.dataset.resolve();out=args.output.resolve()
    manifest=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    # Verify the whole inventory before producing any derived records.
    for entry in manifest['files']:
        path=(root/entry['path']).resolve()
        if not path.is_relative_to(root):raise ValueError('Source path escapes dataset')
        if sha(path.read_bytes())!=entry['sha256']:raise ValueError('Source checksum mismatch: '+entry['path'])
    out.mkdir(parents=True,exist_ok=False)
    backend=Path(__file__).resolve().parents[1]/'backend/sentinelx'
    split={'encoded_powershell':('development','SX-END-001'),
           'purplesharp_valid_users_ntlm_xml':('development','SX-AUTH-002'),
           'purplesharp_remote_spray_xml':('validation','SX-AUTH-002'),
           'nmap':('validation','SX-NET-001'),
           'dnsadmins_member_added':('validation','SX-ID-001')}
    frozen={'adapter_version':VERSION,'source_commit':manifest['commit'],'partition':split,
            'code_sha256':{p.name:sha(p.read_bytes()) for p in [backend/'rules.py',backend/'detection.py',backend/'models.py',backend/'external_data.py']},
            'scope':'Scenario-level expected-rule presence, not per-event ground truth',
            'blind_holdout':False,'reason':'Scenario descriptions and a few format examples were inspected before freezing; validation is not an independent blind benchmark'}
    (out/'evaluation-plan.json').write_text(json.dumps(frozen,indent=2),encoding='utf-8')
    groups=collections.defaultdict(list);stats=[]
    with (out/'normalized.jsonl').open('w',encoding='utf-8',newline='\n') as accepted,(out/'rejected.jsonl').open('w',encoding='utf-8',newline='\n') as rejected:
        for entry in manifest['files']:
            if entry['role']!='telemetry':continue
            path=entry['source_path'];scenario=Path(path).parent.name;data=(root/entry['path']).read_bytes()
            counts=collections.Counter();reasons=collections.Counter();seen=set();started=time.perf_counter()
            for offset,raw in records(data,data.lstrip().startswith(b'<')):
                counts['source_records']+=1
                try:
                    event,origin=normalize(raw,path,entry['sha256'],offset)
                except (ValueError,KeyError,TypeError,OverflowError) as error:
                    counts['rejected']+=1;reason=str(error).split('\n')[0][:200];reasons[reason]+=1
                    rejected.write(json.dumps({'source_path':path,'offset':offset,'length':len(raw),'record_sha256':sha(raw),'reason':reason})+'\n');continue
                counts['accepted']+=1
                accepted.write(json.dumps({'scenario':scenario,'partition':split[scenario][0],'event':event,'provenance':origin})+'\n')
                # Exact raw duplicates within a file are retained in normalization,
                # but cannot manufacture a detection threshold in evaluation.
                if origin['record_sha256'] in seen:counts['exact_duplicates']+=1;continue
                seen.add(origin['record_sha256'])
                groups[scenario].append({**event,'evidence_id':event['event_id'],'simulated':True})
            stats.append({'source_path':path,**counts,'rejection_reasons':dict(reasons),'normalization_seconds':time.perf_counter()-started})
            print(path,dict(counts),flush=True)
    scenarios=[]
    with (out/'findings.jsonl').open('w',encoding='utf-8') as findings_output:
        for name,(partition,expected) in split.items():
            events=groups[name];started=time.perf_counter();findings=detect_all(events,BASELINE)
            counts=collections.Counter(f['rule']['id'] for f in findings)
            for finding in findings:findings_output.write(json.dumps({'scenario':name,'finding':finding})+'\n')
            scenarios.append({'scenario':name,'partition':partition,'expected_rule':expected,'expected_rule_observed':bool(counts[expected]),
                              'usable_events':len(events),'findings_by_rule':dict(counts),'detection_seconds':time.perf_counter()-started})
    report={'source_commit':manifest['commit'],'adapter_version':VERSION,'files':stats,'scenarios':scenarios,
            'source_records':sum(s['source_records'] for s in stats),'accepted':sum(s.get('accepted',0) for s in stats),
            'rejected':sum(s.get('rejected',0) for s in stats),'precision':None,'recall':None,'false_positive_rate':None,
            'limitations':['No independently labelled benign baseline','Scenario presence does not label every event or establish attribution',
                          'Normalization rejects unsupported records; accepted-only results are conditional on telemetry coverage',
                          'No claim of blind held-out evaluation or production capacity','Original source bytes remain in dataset/raw; provenance references exact offsets']}
    assert report['source_records']==report['accepted']+report['rejected']
    (out/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    # Verify every accepted record can be traced back to its exact original bytes.
    cache={}
    for line in (out/'normalized.jsonl').open(encoding='utf-8'):
        p=json.loads(line)['provenance'];data=cache.setdefault(p['source_path'],(root/'raw'/p['source_path']).read_bytes()) if p['source_path'] not in cache else cache[p['source_path']]
        assert sha(data[p['byte_offset']:p['byte_offset']+p['byte_length']])==p['record_sha256']
    checks={p.name:sha(p.read_bytes()) for p in out.iterdir() if p.is_file()}
    (out/'SHA256SUMS.json').write_text(json.dumps(checks,indent=2),encoding='utf-8')
    print(json.dumps({'source_records':report['source_records'],'accepted':report['accepted'],'rejected':report['rejected'],'scenarios':scenarios,'all_record_provenance_verified':True}),flush=True)


if __name__=='__main__':main()
