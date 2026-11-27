"""Bounded raw-file storage and resumable, audited dataset normalization."""
import base64,hashlib,itertools,re
from uuid import uuid4
from sqlalchemy import select,func
from sqlalchemy.orm import Session
from .models import DatasetFile,DatasetRecord,Artifact,Incident
from .store import digest,now
from .external_data import records,normalize,VERSION
from .context import save_artifact

MAX_FILE_BYTES=10*1024*1024
MAX_TOTAL_BYTES=64*1024*1024
MAX_FILES=32
MAX_RECORDS=100000


def sha(raw):return hashlib.sha256(raw).hexdigest()


def create_dataset(store,name,scenario,actor):
    did=uuid4().hex
    payload={'name':name,'scenario':scenario,'created_at':now(),'created_by':str(actor),
             'mode':'historical replay','labels':'unlabelled events; scenario description is not event ground truth'}
    with store.transaction() as (s,h):
        if s.scalar(select(func.count()).select_from(Artifact).where(Artifact.kind=='dataset'))>=32:
            raise ValueError('Dataset quota reached')
        aid='dataset:'+did
        s.add(Artifact(id=aid,kind='dataset',payload=payload))
        store.audit(s,h,'artifact_saved',actor,{'id':aid,'kind':'dataset','sha256':digest(payload)})
    return did


def upload(store,did,name,raw,actor):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',name) or name in {'.','..'}:raise ValueError('Use a simple file name, without paths')
    if not raw or len(raw)>MAX_FILE_BYTES:raise ValueError('File must contain 1 byte to 10 MiB')
    if raw.startswith((b'PK',b'\x1f\x8b',b'BZh',b'\xfd7zXZ')):raise ValueError('Archives/compression are unsupported; upload original XML/VPC logs')
    xml=raw.lstrip().startswith(b'<')
    if not xml:
        first=next((line for line in raw.splitlines() if line.strip()),b'').split()
        if len(first)!=14 or first[0]!=b'2':raise ValueError('Expected Windows XML fragments or default VPC flow v2')
    file_sha=sha(raw)
    with store.transaction() as (s,h):
        if not s.get(Artifact,'dataset:'+did):raise ValueError('Dataset not found')
        existing=s.scalar(select(DatasetFile).where(DatasetFile.dataset_id==did,DatasetFile.name==name))
        if existing:
            if existing.payload['raw_sha256']!=file_sha:raise FileExistsError('File name already has different bytes')
            return {'file_id':existing.id,'duplicate':True,'status':existing.payload['status']}
        for experiment in s.scalars(select(Artifact).where(Artifact.kind=='experiment')):
            if did in experiment.payload['training']+experiment.payload['validation']:
                raise ValueError('Dataset is frozen by an experiment; create a new dataset version')
        for plan in s.scalars(select(Artifact).where(Artifact.kind=='benchmark')):
            if plan.payload['dataset_id']==did:raise ValueError('Dataset is frozen by an evaluation plan')
        all_files=s.scalars(select(DatasetFile)).all()
        if len(all_files)>=MAX_FILES or sum(f.payload['bytes'] for f in all_files)+len(raw)>MAX_TOTAL_BYTES:
            raise ValueError('Dataset storage quota reached (32 files / 64 MiB per instance)')
        fid=uuid4().hex
        payload={'id':fid,'dataset_id':did,'name':name,'raw_sha256':file_sha,'bytes':len(raw),'format':'xml' if xml else 'vpc',
                 'uploaded_at':now(),'collector':str(actor),'adapter_version':VERSION,'status':'queued','records':0,'accepted':0,'rejected':0,
                 'record_root':'0'*64,'last_error':None}
        s.add(DatasetFile(id=fid,dataset_id=did,name=name,raw=raw,payload=payload))
        store.audit(s,h,'dataset_file',actor,{'id':fid,'sha256':digest(payload)})
        return {'file_id':fid,'duplicate':False,'status':'queued'}


def process_batch(store,batch_size=1000):
    with store.transaction() as (s,h):
        file=s.scalar(select(DatasetFile).where(DatasetFile.payload['status'].as_string().in_(['queued','processing'])).order_by(DatasetFile.id))
        if not file:return False
        p=dict(file.payload)
        if sha(file.raw)!=p['raw_sha256']:
            p.update(status='failed',last_error='Raw-file integrity mismatch');file.payload=p
            store.audit(s,h,'dataset_file','system:datasets',{'id':file.id,'sha256':digest(p)})
            return True
        chunk=list(itertools.islice(records(file.raw,p['format']=='xml'),p['records'],p['records']+batch_size))
        for offset,raw in chunk:
            if p['records']>=MAX_RECORDS:
                p.update(status='failed',last_error='100,000-record limit reached; original file retained');break
            ordinal=p['records'];rid=digest([file.id,ordinal]);origin={'file_id':file.id,'raw_sha256':p['raw_sha256'],'offset':offset,'length':len(raw),'record_sha256':sha(raw)}
            try:
                event,_=normalize(raw,file.name,p['raw_sha256'],offset)
                event['event_id']=rid
                payload={'event':event,'origin':origin,'rejection':None}
                p['accepted']+=1
            except (ValueError,KeyError,TypeError,OverflowError) as error:
                event=None;payload={'event':None,'origin':origin,'rejection':str(error).split('\n')[0][:200]};p['rejected']+=1
            rd=digest(payload)
            s.add(DatasetRecord(id=rid,file_id=file.id,ordinal=ordinal,timestamp=event['timestamp'] if event else None,
                                action=event['action'] if event else None,payload=payload,digest=rd))
            p['record_root']=digest([p['record_root'],rid,rd]);p['records']+=1
        if p['status']!='failed':p['status']='complete' if len(chunk)<batch_size else 'processing'
        p['updated_at']=now();file.payload=p
        store.audit(s,h,'dataset_file','system:datasets',{'id':file.id,'sha256':digest(p)})
        return True


def verify_snapshot(session,audits):
    commits={a.payload['data']['id']:a.payload['data']['sha256'] for a in audits if a.payload['kind']=='dataset_file'}
    errors=[];files=session.scalars(select(DatasetFile)).all()
    for f in files:
        p=f.payload;root='0'*64;count=0
        if commits.get(f.id)!=digest(p) or sha(f.raw)!=p['raw_sha256'] or f.id!=p['id'] or f.dataset_id!=p['dataset_id'] or f.name!=p['name']:
            errors.append('dataset_file:'+f.id)
        for r in session.scalars(select(DatasetRecord).where(DatasetRecord.file_id==f.id).order_by(DatasetRecord.ordinal)):
            o=r.payload['origin'];ev=r.payload['event'];data=f.raw[o['offset']:o['offset']+o['length']]
            if (digest(r.payload)!=r.digest or sha(data)!=o['record_sha256'] or o['raw_sha256']!=p['raw_sha256'] or
                r.ordinal!=count or r.id!=digest([f.id,count]) or o['file_id']!=f.id or
                r.timestamp!=(ev['timestamp'] if ev else None) or r.action!=(ev['action'] if ev else None)):
                errors.append('dataset_record:'+r.id)
            root=digest([root,r.id,r.digest]);count+=1
        if root!=p['record_root'] or count!=p['records']:errors.append('dataset_root:'+f.id)
    for fid in commits.keys()-{f.id for f in files}:errors.append('missing_dataset_file:'+fid)
    return errors


def summaries(store):
    with Session(store.engine) as s:
        datasets=s.scalars(select(Artifact).where(Artifact.kind=='dataset')).all()
        files=s.scalars(select(DatasetFile)).all()
        return [{'id':d.id.removeprefix('dataset:'),**d.payload,'files':[f.payload for f in files if f.dataset_id==d.id.removeprefix('dataset:')]} for d in datasets]


def events(store,did):
    with Session(store.engine) as s:
        if not s.get(Artifact,'dataset:'+did):raise ValueError('Dataset not found')
        files=s.scalars(select(DatasetFile).where(DatasetFile.dataset_id==did)).all()
        if not files or any(f.payload['status']!='complete' for f in files):raise ValueError('Dataset is not completely parsed')
        return [{**r.payload['event'],'evidence_id':r.id,'simulated':False,'replay':True} for r in s.scalars(
            select(DatasetRecord).join(DatasetFile).where(DatasetFile.dataset_id==did,DatasetRecord.action.is_not(None)).order_by(DatasetRecord.timestamp,DatasetRecord.id))]


def evidence(session,eid):
    r=session.get(DatasetRecord,eid)
    if not r:return None
    f=session.get(DatasetFile,r.file_id);o=r.payload['origin'];raw=f.raw[o['offset']:o['offset']+o['length']]
    return {'envelope':{'id':r.id,'event':r.payload['event'],'provenance':o,'rejection':r.payload['rejection'],
                       'namespace':'dataset:'+f.dataset_id,'mode':'historical replay','collector':f.payload['collector'],
                       'received_at':f.payload['uploaded_at'],'adapter':f.payload['adapter_version']},'sha256':r.digest,
            'raw_base64':base64.b64encode(raw).decode(),'audit_sequence':None,'commitment':'dataset record root in audit chain'}


def replay(store,did,actor):
    if not store.verify()['valid']:raise ValueError('Integrity verification failed')
    from .rules import detect_all
    from .detection import investigate
    from .governance import active_rule,enabled_rules
    original=events(store,did);seen=set();data=[]
    for event in original:
        raw_hash=event['metadata']['origin']['record_sha256']
        if raw_hash not in seen:data.append(event)
        seen.add(raw_hash)
    allowed=enabled_rules(store);found=detect_all(data,active_rule(store))
    with store.transaction() as (s,h):
        ids=[]
        for finding in found:
            if finding['rule']['id'] not in allowed:continue
            assessment=investigate(finding,data);assessment['data_mode']='historical replay';assessment['dataset_id']=did
            s.merge(Incident(id=assessment['id'],namespace='dataset:'+did,assessment=assessment));ids.append(assessment['id'])
            store.audit(s,h,'investigation',actor,{'id':assessment['id'],'assessment_sha256':digest(assessment)})
    return {'dataset_id':did,'events':len(data),'exact_duplicates_excluded_from_detection':len(original)-len(data),
            'incidents':len(ids),'incident_ids':ids,'mode':'historical replay'}
