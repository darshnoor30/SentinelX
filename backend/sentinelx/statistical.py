"""Explainable fitted statistical anomaly baselines with JSON-only artifacts.

No supervised claims, pretrained classifiers, pickle loading or dataset egress.
"""
import math,statistics,time
from collections import defaultdict,deque,Counter
from .analytics import quantile,distribution
from .detection import seconds
from .store import digest

FEATURE_VERSION='causal-v1'
NUMERIC=['log_bytes','log_command_length','log_events_60s','log_failures_60s','log_unique_ports_60s','log_processes_60s','hour_sin','hour_cos','missing_source_ip','missing_user']


def features(events):
    windows=defaultdict(deque);actions=defaultdict(Counter);ports=defaultdict(Counter);result=[]
    for e in sorted(events,key=lambda e:(seconds(e),e['evidence_id'])):
        t=seconds(e);host=e['asset_id'];w=windows[host];counts=actions[host];destinations=ports[host]
        while w and t-seconds(w[0])>60:
            old=w.popleft();counts[old['action']]-=1
            if old.get('destination_port') is not None:
                port=old['destination_port'];destinations[port]-=1
                if not destinations[port]:del destinations[port]
        w.append(e);counts[e['action']]+=1
        if e.get('destination_port') is not None:destinations[e['destination_port']]+=1
        hour=(t%86400)/86400*2*math.pi
        numeric=[math.log1p(e.get('bytes_out') or 0),math.log1p(len(e.get('command_line') or '')),
                 math.log1p(len(w)),math.log1p(counts['login_failed']),
                 math.log1p(len(destinations)),math.log1p(counts['process_start']),math.sin(hour),math.cos(hour),
                 float(e.get('source_ip') is None),float(e.get('user') is None)]
        result.append({'evidence_id':e['evidence_id'],'timestamp':e['timestamp'],'action':e['action'],'numeric':numeric})
    return result


def vectors(rows,categories):
    return [r['numeric']+[float(r['action']==c) for c in categories]+[float(r['action'] not in categories)] for r in rows]


def scores(artifact,rows):
    if artifact.get('feature_version')!=FEATURE_VERSION or artifact.get('algorithm') not in {'robust_mad','standard_z'}:raise ValueError('Unsupported artifact')
    xs=vectors(rows,artifact['categories']);centers=artifact['center'];scale=artifact['scale']
    if len(centers)!=len(NUMERIC)+len(artifact['categories'])+1 or len(scale)!=len(centers):raise ValueError('Invalid artifact dimensions')
    if not all(math.isfinite(x) and x>0 for x in scale) or not all(math.isfinite(x) for x in centers):raise ValueError('Invalid model parameters')
    names=NUMERIC+['action:'+c for c in artifact['categories']]+['action:unseen']
    result=[]
    for row,x in zip(rows,xs):
        contributions=[abs(a-b)/s for a,b,s in zip(x,centers,scale)]
        score=max(contributions)
        result.append({'evidence_id':row['evidence_id'],'score':score,'anomalous':score>artifact['threshold'],
                       'strongest_feature':names[contributions.index(score)],'unknown_category':row['action'] not in artifact['categories']})
    return result


def fit(rows,algorithm):
    if len(rows)<20:raise ValueError('At least 20 accepted training records required for a descriptive baseline')
    if algorithm not in {'robust_mad','standard_z'}:raise ValueError('Unsupported statistical baseline')
    categories=sorted({r['action'] for r in rows});xs=vectors(rows,categories);columns=list(zip(*xs));center=[];scale=[]
    for column in columns:
        c=statistics.median(column) if algorithm=='robust_mad' else statistics.mean(column)
        spread=statistics.median(abs(x-c) for x in column)*1.4826 if algorithm=='robust_mad' else statistics.pstdev(column)
        center.append(c);scale.append(max(spread,1.0))
    artifact={'algorithm':algorithm,'feature_version':FEATURE_VERSION,'categories':categories,'center':center,'scale':scale,'threshold':0,
              'config':{'threshold_quantile':.99,'scale_floor':1.0,'window_seconds':60,'seed':7103},
              'preprocessing':'Missing numerical values map to zero with explicit missing-identity flags; log1p count/size features; training-only categories/scales. Identifiers and command text are not model inputs.'}
    train_scores=[s['score'] for s in scores(artifact,rows)];artifact['threshold']=quantile(train_scores,.99)
    artifact['training_feature_ranges']=[[quantile(c,.05),quantile(c,.95)] for c in columns]
    artifact['training_score_distribution']=distribution(train_scores)
    return artifact


def evaluate(artifact,rows):
    start=time.perf_counter();predictions=scores(artifact,rows);elapsed=time.perf_counter()-start
    xs=vectors(rows,artifact['categories']);ranges=artifact['training_feature_ranges']
    outside=[sum(x[i]<low or x[i]>high for x in xs)/len(xs) if xs else None for i,(low,high) in enumerate(ranges)]
    return {'records':len(rows),'anomalies':sum(p['anomalous'] for p in predictions),
            'alert_fraction':sum(p['anomalous'] for p in predictions)/len(rows) if rows else None,
            'score_distribution':distribution([p['score'] for p in predictions]),'inference_seconds':elapsed,
            'milliseconds_per_record':elapsed*1000/len(rows) if rows else None,
            'unknown_action_fraction':sum(p['unknown_category'] for p in predictions)/len(rows) if rows else None,
            'feature_outside_training_p05_p95_fraction':outside,'accuracy':None,'precision':None,'recall':None,'f1':None,
            'interpretation':'Anomaly volume and distribution shift only. No event labels: no classification metrics or false-positive rate.'},predictions
