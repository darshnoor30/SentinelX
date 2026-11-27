"""Fail-closed deployment configuration and per-database organization binding."""
import os
import re
from pathlib import Path
from dataclasses import dataclass
from urllib.parse import urlsplit
from sqlalchemy import select, func
from .models import Artifact, Evidence, DatasetFile, DatasetRecord
from .store import digest, now


def secret(name):
    path=os.environ.get(name+'_FILE')
    if path:
        if os.environ.get(name):
            raise RuntimeError(f'Configure only {name} or {name}_FILE')
        return Path(path).read_text(encoding='utf-8').strip()
    return os.environ.get(name,'')


@dataclass(frozen=True)
class Runtime:
    production: bool
    tenant: str
    allowed_hosts: tuple[str,...]
    max_events: int
    max_pending: int


def configuration(database_url, tokens):
    mode=os.environ.get('SX_ENV','development')
    if mode not in {'development','production'}:
        raise RuntimeError('SX_ENV must be development or production')
    prod=mode=='production'
    tenant=os.environ.get('SX_TENANT_ID','local')
    hosts=tuple(x.strip() for x in os.environ.get('SX_ALLOWED_HOSTS','localhost,127.0.0.1,testserver').split(',') if x.strip())
    max_events=int(os.environ.get('SX_MAX_EVENTS','10000' if prod else '1000000'))
    max_pending=int(os.environ.get('SX_MAX_PENDING','1000' if prod else '1000000'))
    if not 1<=max_pending<=max_events<=1000000:
        raise RuntimeError('Capacity must satisfy 1 <= pending <= events <= 1000000')
    if prod:
        from .identity import valid_issuer
        if not valid_issuer(os.environ.get('SX_OIDC_ISSUER','')):
            raise RuntimeError('Production requires SX_OIDC_ISSUER for explicit subject binding')
        if not re.fullmatch(r'[a-z][a-z0-9-]{2,39}',tenant) or tenant=='local':
            raise RuntimeError('Production requires a unique SX_TENANT_ID')
        if not database_url.startswith('postgresql'):
            raise RuntimeError('Production requires a dedicated PostgreSQL database')
        if tokens or os.environ.get('SX_BOOTSTRAP_TOKENS')!='false':
            raise RuntimeError('Production forbids bootstrap tokens')
        if not hosts or any('*' in h for h in hosts):
            raise RuntimeError('Production requires explicit allowed hosts')
        public=urlsplit(os.environ.get('SX_PUBLIC_URL',''))
        if public.scheme!='https' or not public.hostname or public.hostname not in hosts or public.username or public.password or public.query or public.fragment:
            raise RuntimeError('Production requires an HTTPS public URL with an allowed host')
        if len(secret('SX_CHECKPOINT_KEY'))<32:
            raise RuntimeError('Production requires an independently retained checkpoint key')
        if os.environ.get('SX_AUTH_GATEWAY')!='oidc-proxy':
            raise RuntimeError('Production requires the isolated OIDC gateway deployment')
        if os.environ.get('SX_PROCESSOR_ENABLED','true').lower()!='true':
            raise RuntimeError('Production requires the background processor')
    return Runtime(prod,tenant,hosts,max_events,max_pending)


def bind_tenant(store, tenant):
    """Prevent repointing an instance at another organization's existing database."""
    with store.transaction() as (session,head):
        row=session.get(Artifact,'deployment:tenant')
        if row:
            if row.payload['tenant_id']!=tenant:
                raise RuntimeError('Database is bound to a different organization')
            return
        if any(session.scalar(select(func.count()).select_from(model))
               for model in (Evidence, Artifact, DatasetFile, DatasetRecord)):
            raise RuntimeError('Unbound database contains evidence or research artifacts; migrate explicitly before production')
        payload={'tenant_id':tenant,'bound_at':now()}
        session.add(Artifact(id='deployment:tenant',kind='deployment',payload=payload))
        store.audit(session,head,'artifact_saved','system:provisioning',
                    {'id':'deployment:tenant','kind':'deployment','sha256':digest(payload)})
