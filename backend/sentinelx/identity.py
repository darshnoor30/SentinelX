"""Explicit issuer/subject -> local-account binding behind the isolated OIDC gateway.

This is an additional identity match, not JWT verification. Only the configured
private gateway may reach the application; the public edge strips identity headers.
"""
import hmac
from urllib.parse import urlsplit
from sqlalchemy import select,delete
from sqlalchemy.orm import Session
from .models import Artifact,Account,LoginSession
from .store import digest,now


def valid_issuer(issuer):
    u=urlsplit(issuer)
    return u.scheme=='https' and bool(u.hostname) and not (u.username or u.password or u.query or u.fragment)


def bind_subject(store,username,issuer,subject,tenant,actor='local-cli'):
    if not valid_issuer(issuer) or not 1<=len(subject)<=255 or any(ord(c)<33 or ord(c)>126 for c in subject):
        raise ValueError('An HTTPS issuer and printable opaque subject are required')
    with store.transaction() as (s,h):
        deployment=s.get(Artifact,'deployment:tenant')
        if not deployment or deployment.payload['tenant_id']!=tenant:raise ValueError('Bind the organization before provisioning identity')
        if not s.get(Account,username):raise ValueError('Create the local account first')
        aid='identity:'+username
        existing=s.get(Artifact,aid)
        identity={'username':username,'issuer':issuer,'subject':subject,'tenant':tenant}
        if existing:
            if all(existing.payload.get(k)==v for k,v in identity.items()):return existing.payload
            raise ValueError('Identity is immutable; disable the account and provision a new account for a changed subject')
        for row in s.scalars(select(Artifact).where(Artifact.kind=='identity-binding')):
            if all(row.payload.get(k)==identity[k] for k in ('issuer','subject','tenant')):raise ValueError('Subject already bound to another account')
        payload={**identity,'bound_at':now(),'bound_by':str(actor)}
        s.add(Artifact(id=aid,kind='identity-binding',payload=payload))
        s.execute(delete(LoginSession).where(LoginSession.username==username))
        store.audit(s,h,'artifact_saved',actor,{'id':aid,'kind':'identity-binding','sha256':digest(payload)})
        return payload


def matches(store,username,issuer,subject,tenant):
    if not subject or len(subject)>255:return False
    with Session(store.engine) as s:
        row=s.get(Artifact,'identity:'+str(username))
        if not row or row.kind!='identity-binding':return False
        return all(hmac.compare_digest(str(row.payload.get(k,'')).encode(),v.encode())
                   for k,v in {'username':str(username),'issuer':issuer,'subject':subject,'tenant':tenant}.items())
