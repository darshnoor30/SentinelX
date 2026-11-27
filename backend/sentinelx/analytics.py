"""Traceable descriptive analytics; missing labels never become benign labels."""
import math,statistics
from collections import Counter
from datetime import datetime,timezone


def quantile(values,p):
    values=sorted(values)
    if not values:return None
    position=(len(values)-1)*p;lo=int(position);hi=min(lo+1,len(values)-1)
    return values[lo]+(values[hi]-values[lo])*(position-lo)


def distribution(values):
    q1=quantile(values,.25);q3=quantile(values,.75)
    outliers=sum(x<q1-1.5*(q3-q1) or x>q3+1.5*(q3-q1) for x in values) if values else 0
    return {'count':len(values),'min':min(values) if values else None,'max':max(values) if values else None,
            'mean':statistics.mean(values) if values else None,'p50':quantile(values,.5),'p95':quantile(values,.95),'iqr_outliers':outliers}


def filter_events(events,start=None,end=None,action=None):
    def parse(value):
        result=datetime.fromisoformat(value.replace('Z','+00:00'))
        if result.tzinfo is None:raise ValueError('Time filters require a timezone')
        return result.astimezone(timezone.utc)
    start=parse(start) if start else None;end=parse(end) if end else None
    if start and end and end<start:raise ValueError('End precedes start')
    return [e for e in events if (not start or parse(e['timestamp'])>=start) and (not end or parse(e['timestamp'])<=end) and (not action or e['action']==action)]


def eda(events):
    fields=('user','source_ip','source_host','session_id','process_name','command_line','destination_ip','destination_port','bytes_out','domain')
    missing={key:sum(e.get(key) is None for e in events) for key in fields}
    types={key:dict(Counter(type(e.get(key)).__name__ for e in events)) for key in fields}
    counts=lambda key:Counter(str(e[key]) for e in events if e.get(key) is not None)
    originals=[e.get('metadata',{}).get('origin',{}).get('record_sha256') for e in events]
    originals=[x for x in originals if x]
    actions=counts('action');hosts=counts('asset_id');sources=counts('source_ip');destinations=counts('destination_ip')
    times=Counter(e['timestamp'][:13]+':00:00Z' for e in events)
    pairs=[(e['bytes_out'],e['metadata']['packets']) for e in events if e.get('bytes_out') is not None and isinstance(e.get('metadata',{}).get('packets'),int)]
    correlation={'available':False,'reason':'Insufficient nonconstant paired flow byte/packet measurements'}
    if len(pairs)>=3:
        try:correlation={'available':True,'fields':['bytes_out','packets'],'records':len(pairs),'pearson':statistics.correlation([x for x,y in pairs],[y for x,y in pairs]),'interpretation':'Association in recorded flows, not causation or malicious intent'}
        except statistics.StatisticsError:pass
    from .rules import suspicious_powershell
    return {'events':len(events),'actions':dict(actions),'events_over_time':dict(sorted(times.items())),
            'missing_values':missing,'field_types':types,'cardinality':{k:len(counts(k)) for k in fields},
            'exact_raw_duplicates':len(originals)-len(set(originals)),'top_hosts':hosts.most_common(15),
            'top_sources':sources.most_common(15),'top_destinations':destinations.most_common(15),
            'authentication_failures':actions['login_failed'],'suspicious_process_events':sum(e['action']=='process_start' and suspicious_powershell(e) for e in events),
            'repeated_connection_pairs':sum(n>1 for n in Counter((e['source_ip'],e['destination_ip'],e['destination_port']) for e in events if e['action']=='connection').values()),
            'numerical':{'bytes_out':distribution([e['bytes_out'] for e in events if e.get('bytes_out') is not None]),
                         'command_length':distribution([len(e['command_line']) for e in events if e.get('command_line') is not None])},
            'correlations':correlation,
            'labels':{'available':False,'benign':None,'malicious':None},
            'limitation':'Descriptive statistics of accepted, filtered records; rejected records and source counts are reported separately. A suspicious pattern is not confirmed malicious intent.'}
