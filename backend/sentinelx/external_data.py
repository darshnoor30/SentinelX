"""Offline external-log normalization. Never executes commands or resolves hostnames.

Offsets identify exact bytes in retained original files. Unsupported records are
reported, never coerced into a supported action or supplied with invented values.
"""
import hashlib
import ipaddress
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from .models import EventInput

VERSION = 'external-v2'
NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'


class Unsupported(ValueError):
    pass


def records(data, xml):
    if not xml:
        offset=0
        for line in data.splitlines(keepends=True):
            if line.strip():yield offset,line
            offset+=len(line)
        return
    end=0
    for match in re.finditer(rb'<Event\b[^>]*>.*?</Event>',data,re.DOTALL):
        if data[end:match.start()].strip():
            yield end,data[end:match.start()]
        yield match.start(),match.group()
        end=match.end()
    if data[end:].strip():yield end,data[end:]


def windows(raw):
    if b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
        raise Unsupported('XML declarations/entities are forbidden')
    try:root=ET.fromstring(raw)
    except ET.ParseError as error:raise Unsupported('Malformed XML record') from error
    if root.tag!=NS+'Event':raise Unsupported('Expected Windows event namespace')
    system=root.find(NS+'System')
    if system is None:raise Unsupported('Missing System element')
    def sys(name):
        value=system.findtext(NS+name)
        if not value:raise Unsupported('Missing System.'+name)
        return value
    data={}
    for node in root.findall(NS+'EventData/'+NS+'Data'):
        name=node.get('Name')
        if name in data:raise Unsupported('Duplicate EventData field')
        data[name]=node.text
    def val(name):return data.get(name) if data.get(name) not in {None,'','-'} else None
    eid=int(sys('EventID'));provider=system.find(NS+'Provider')
    provider=provider.get('Name','') if provider is not None else ''
    time=system.find(NS+'TimeCreated')
    if time is None or not time.get('SystemTime'):raise Unsupported('Missing event timestamp')
    event={'timestamp':time.get('SystemTime'),'asset_id':sys('Computer'),
           'user':None,'source_ip':None,'metadata':{'windows_event_id':eid,'provider':provider,
           'channel':sys('Channel'),'original_record_id':sys('EventRecordID'),'original_timestamp':time.get('SystemTime')}}
    if provider=='Microsoft-Windows-Security-Auditing' and eid in {4624,4625}:
        user=val('TargetUserName');domain=val('TargetDomainName')
        event.update(event_type='authentication',action='login_success' if eid==4624 else 'login_failed',
                     user=(domain+'\\'+user if domain and user else user),source_ip=val('IpAddress'))
        if event['source_ip'] is None and val('WorkstationName'):
            event['source_host']=val('WorkstationName')
        # A failed logon does not establish an authenticated session.
        if eid==4624 and val('TargetLogonId') not in {None,'0x0'}:event['session_id']=val('TargetLogonId')
        event['metadata'].update(logon_type=val('LogonType'),status=val('Status'),substatus=val('SubStatus'))
    elif provider=='Microsoft-Windows-Security-Auditing' and eid==4688:
        user=val('TargetUserName') or val('SubjectUserName')
        domain=val('TargetDomainName') if val('TargetUserName') else val('SubjectDomainName')
        event.update(event_type='process',action='process_start',user=(domain+'\\'+user if domain and user else user),
                     process_name=val('NewProcessName'),command_line=val('CommandLine'))
        event['metadata'].update(parent_image=val('ParentProcessName'))
    elif provider=='Microsoft-Windows-Sysmon' and eid==1:
        event.update(event_type='process',action='process_start',user=val('User'),process_name=val('Image'),command_line=val('CommandLine'))
        if val('LogonId') not in {None,'0x0'}:event['session_id']=val('LogonId')
        event['metadata'].update(parent_image=val('ParentImage'),process_guid=val('ProcessGuid'))
    elif provider=='Microsoft-Windows-Security-Auditing' and eid in {4728,4732,4756}:
        # Membership is observed. Whether it grants privilege depends on the group.
        group=val('TargetUserName')
        if (group or '').lower() not in {'dnsadmins','domain admins','enterprise admins','administrators','schema admins'}:
            raise Unsupported('Group membership without a recognized privileged group')
        member=val('MemberName') or val('MemberSid')
        if not member:raise Unsupported('Missing added member identity')
        event.update(event_type='identity',action='privilege_granted',user=member)
        event['metadata'].update(group_name=group,member_sid=val('MemberSid'),actor=val('SubjectUserName'))
    else:raise Unsupported('Unsupported provider/event: '+provider+'/'+str(eid))
    return event


def vpc(raw):
    values=raw.decode('utf-8').split()
    if len(values)!=14 or values[0]!='2':raise Unsupported('Only default 14-field VPC flow version 2 is supported')
    version,account,interface,src,dst,sport,dport,protocol,packets,count,start,end,action,status=values
    if status!='OK':raise Unsupported('VPC flow status is not OK')
    if action not in {'ACCEPT','REJECT'}:raise Unsupported('Unknown VPC disposition')
    if protocol not in {'6','17'}:raise Unsupported('Only TCP/UDP flow records supported')
    ipaddress.ip_address(src);ipaddress.ip_address(dst)
    if int(end)<int(start) or int(packets)<0:raise Unsupported('Invalid flow interval/count')
    return {'timestamp':datetime.fromtimestamp(int(start),timezone.utc).isoformat(),
            'event_type':'network','action':'connection','asset_id':'ip:'+src,'user':None,'source_ip':src,
            'destination_ip':dst,'destination_port':int(dport),'bytes_out':int(count),
            'metadata':{'flow_end_epoch':int(end),'protocol':int(protocol),'packets':int(packets),'disposition':action,
                        'account':account,'interface':interface,'source_port':int(sport),
                        'asset_identity_basis':'Observed source IP; host identity and flow direction relative to ENI are unknown'}}


def normalize(raw,path,file_sha,offset):
    if len(raw)>65536:raise Unsupported('Source record exceeds 64 KiB')
    event=windows(raw) if raw.lstrip().startswith(b'<') else vpc(raw)
    origin={'source_path':path,'file_sha256':file_sha,'byte_offset':offset,'byte_length':len(raw),
            'record_sha256':hashlib.sha256(raw).hexdigest(),'adapter_version':VERSION}
    event['source']='splunk-eval:'+hashlib.sha256(path.encode()).hexdigest()[:24]
    event['event_id']=hashlib.sha256((path+':'+file_sha+':'+str(offset)).encode()).hexdigest()
    event['metadata']['origin']=origin
    return EventInput.model_validate(event).model_dump(mode='json'),origin
