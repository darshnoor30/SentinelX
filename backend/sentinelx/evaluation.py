"""Frozen, independently reviewed evaluation. Never invent event labels."""
import math
from uuid import uuid4
from sqlalchemy import select
from sqlalchemy.orm import Session
from .models import Artifact,DatasetFile
from .store import digest,now
from . import datasets,statistical


def unique_events(store,did):
    seen=set();result=[]
    for event in datasets.events(store,did):
        raw=event['metadata']['origin']['record_sha256']
        if raw not in seen:result.append(event)
        seen.add(raw)
    return result


def freeze(store,mid,did,actor):
    if not store.verify()['valid']:raise ValueError('Integrity verification failed')
    with store.transaction() as (s,h):
        events=unique_events(store,did)
        if not events:raise ValueError('Evaluation requires accepted records')
        model=s.get(Artifact,'model:'+mid)
        if not model:raise ValueError('Model not found')
        training=s.get(Artifact,'experiment:'+model.payload['experiment_id']).payload
        if training['status']!='complete':raise ValueError('Experiment is incomplete')
        prior_ids=training['training']+training['validation']
        current=s.get(Artifact,'dataset:'+did).payload
        if did in prior_ids or current['scenario'].strip().lower() in {s.get(Artifact,'dataset:'+i).payload['scenario'].strip().lower() for i in prior_ids}:
            raise ValueError('Evaluation must exclude training and development validation groups')
        hashes={f.payload['raw_sha256'] for f in s.scalars(select(DatasetFile).where(DatasetFile.dataset_id.in_(prior_ids)))}
        files=s.scalars(select(DatasetFile).where(DatasetFile.dataset_id==did)).all()
        if any(f.payload['raw_sha256'] in hashes for f in files):raise ValueError('Source-file overlap')
        prior_raw={e['metadata']['origin']['record_sha256'] for prior in prior_ids for e in datasets.events(store,prior)}
        if any(e['metadata']['origin']['record_sha256'] in prior_raw for e in events):raise ValueError('Source-record overlap')
        count=len(s.scalars(select(Artifact).where(Artifact.kind=='benchmark')).all())
        if count>=32:raise ValueError('Evaluation plan quota reached')
        bid=uuid4().hex
        payload={'id':bid,'model_id':mid,'model_sha256':model.payload['model_sha256'],'dataset_id':did,
                 'files':[{'id':f.id,'raw_sha256':f.payload['raw_sha256'],'record_root':f.payload['record_root']} for f in files],
                 'record_ids':[e['evidence_id'] for e in events],'created_by':str(actor),'created_at':now(),'status':'awaiting_labels',
                 'blind_test':False,'scope':'Reviewed external event labels; independence and representativeness require separate evidence'}
        s.add(Artifact(id='benchmark:'+bid,kind='benchmark',payload=payload))
        store.audit(s,h,'artifact_saved',actor,{'id':'benchmark:'+bid,'kind':'benchmark','sha256':digest(payload)})
        return payload


def label(store,bid,labels,actor):
    if not isinstance(labels,list):raise ValueError('Labels must be a list')
    with store.transaction() as (s,h):
        row=s.get(Artifact,'benchmark:'+bid)
        if not row or row.payload['status']!='awaiting_labels':raise ValueError('Plan is not accepting labels')
        if row.payload.get('labelled_by',str(actor))!=str(actor):raise ValueError('Label batches must have the same author')
        by_id={entry['evidence_id']:entry for entry in row.payload.get('labels',[])}
        incoming=set()
        for entry in labels:
            if set(entry)!={'evidence_id','label','reference'} or entry['label'] not in {'benign','malicious'} or not isinstance(entry['reference'],str) or not 10<=len(entry['reference'])<=1000:
                raise ValueError('Each label requires evidence_id, benign/malicious and a substantive review reference')
            if entry['evidence_id'] in incoming:raise ValueError('Duplicate evidence label')
            incoming.add(entry['evidence_id'])
            if entry['evidence_id'] in by_id and by_id[entry['evidence_id']]!=entry:raise ValueError('Submitted labels are immutable')
            by_id[entry['evidence_id']]=entry
        expected=set(row.payload['record_ids'])
        if not set(by_id)<=expected:raise ValueError('Label refers to evidence outside the frozen set')
        complete=set(by_id)==expected
        payload={**row.payload,'labels':list(by_id.values()),'labelled_by':str(actor),'labelled_at':now(),'status':'awaiting_review' if complete else 'awaiting_labels'}
        row.payload=payload;store.audit(s,h,'artifact_saved',actor,{'id':row.id,'kind':row.kind,'sha256':digest(payload)})
        return payload


def approve(store,bid,actor,reason):
    if not isinstance(reason,str) or len(reason)<15:raise ValueError('Substantive review reason required')
    with store.transaction() as (s,h):
        row=s.get(Artifact,'benchmark:'+bid)
        if not row or row.payload['status']!='awaiting_review':raise ValueError('Labels are not ready for review')
        model=s.get(Artifact,'model:'+row.payload['model_id'])
        if str(actor) in {row.payload['labelled_by'],model.payload['trained_by']}:raise ValueError('A different reviewer from the label author and trainer is required')
        payload={**row.payload,'status':'approved','reviewed_by':str(actor),'review_reason':reason,'reviewed_at':now()}
        row.payload=payload;store.audit(s,h,'artifact_saved',actor,{'id':row.id,'kind':row.kind,'sha256':digest(payload)})
        return payload


def wilson(successes,total):
    if not total:return None
    z=1.959963984540054;p=successes/total;denominator=1+z*z/total
    center=(p+z*z/(2*total))/denominator
    radius=z*math.sqrt(p*(1-p)/total+z*z/(4*total*total))/denominator
    return [max(0,center-radius),min(1,center+radius)]


def evaluate(store,bid):
    if not store.verify()['valid']:raise ValueError('Integrity verification failed')
    with Session(store.engine) as s:
        row=s.get(Artifact,'benchmark:'+bid)
        if not row or row.payload['status']!='approved':raise ValueError('Independent label approval required')
        plan=row.payload;model=s.get(Artifact,'model:'+plan['model_id']).payload
    if digest(model['model'])!=plan['model_sha256']:raise ValueError('Frozen model changed')
    events=unique_events(store,plan['dataset_id'])
    if {e['evidence_id'] for e in events}!=set(plan['record_ids']):raise ValueError('Frozen record set changed')
    _,predictions=statistical.evaluate(model['model'],statistical.features(events))
    labels={e['evidence_id']:e['label'] for e in plan['labels']};counts={'tp':0,'fp':0,'tn':0,'fn':0}
    for prediction in predictions:
        positive=labels[prediction['evidence_id']]=='malicious'
        key=('tp' if positive else 'fp') if prediction['anomalous'] else ('fn' if positive else 'tn')
        counts[key]+=1
    tp,fp,tn,fn=(counts[k] for k in ('tp','fp','tn','fn'));n=tp+fp+tn+fn
    metrics=None
    if tp+fn and tn+fp:
        metrics={'accuracy':(tp+tn)/n,'precision':tp/(tp+fp) if tp+fp else None,'recall':tp/(tp+fn),
                 'f1':2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None,'false_positive_rate':fp/(fp+tn),
                 'recall_wilson95':wilson(tp,tp+fn),'false_positive_rate_wilson95':wilson(fp,fp+tn)}
    return {'benchmark_id':bid,'records':n,'confusion_matrix':counts,'metrics':metrics,'blind_test':False,
            'claim':'Fixed anomaly threshold compared with explicitly reviewed labels; not automatic proof of production effectiveness',
            'limits':['Intervals assume independent Bernoulli trials; correlated events violate that assumption','Both classes required for classification metrics','No automatic model selection or activation','Representative population and independent blind collection remain unverified']}
