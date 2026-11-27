import base64
import hashlib
import hmac
import secrets
import time
from functools import lru_cache
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from .models import Account, LoginSession


class Principal(str):
    def __new__(cls, name, role):
        obj = super().__new__(cls, name)
        obj.role = role
        return obj


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[a-zA-Z0-9_.@-]+$")
    password: str = Field(min_length=12, max_length=256)


def password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    value = hashlib.scrypt(password.encode(), salt=salt, n=131072, r=8, p=1, dklen=32, maxmem=256*1024**2)
    return "scrypt$131072$8$1$"+base64.b64encode(salt).decode()+"$"+base64.b64encode(value).decode()


def password_matches(password, encoded):
    try:
        if encoded.startswith('scrypt$131072$8$1$'):
            salt=base64.b64decode(encoded.split('$')[4],validate=True)
            return hmac.compare_digest(password_hash(password,salt),encoded)
        # Revision-0.3 hashes are verified only for migration on successful login.
        salt, expected=encoded.split(':')
        value=hashlib.scrypt(password.encode(),salt=base64.b64decode(salt,validate=True),n=16384,r=8,p=1,dklen=32)
        return hmac.compare_digest(base64.b64encode(value).decode(),expected)
    except (ValueError,IndexError):
        return False


@lru_cache(maxsize=1)
def dummy_hash():
    return password_hash('not-a-real-password',b'0'*16)


def create_account(store, credentials, role, actor):
    encoded = password_hash(credentials.password)
    with store.transaction() as (session, head):
        if session.get(Account, credentials.username):
            raise ValueError("Username already exists")
        session.add(Account(username=credentials.username, role=role, password_hash=encoded))
        store.audit(session, head, "account_created", actor, {"username": credentials.username, "role": role})


def login(store, credentials):
    # Compute the same work factor even for nonexistent users.
    dummy = dummy_hash()
    # Expensive scrypt work must not monopolize the serialized evidence ledger.
    with Session(store.engine) as session:
        account = session.get(Account, credentials.username)
        observed = account.password_hash if account else None
    valid = password_matches(credentials.password, observed or dummy)
    upgraded = password_hash(credentials.password) if valid and observed and not observed.startswith('scrypt$131072$8$1$') else None
    with store.transaction() as (session, head):
        account = session.get(Account, credentials.username)
        # Recheck after hashing: a concurrent disable/password change must win.
        if not account or account.disabled or not valid or account.password_hash != observed:
            store.audit(session, head, "login_failed", "anonymous", {"username": credentials.username})
            result = None
        else:
            if upgraded:
                account.password_hash=upgraded
            token = secrets.token_urlsafe(48)
            expires = time.time() + 3600
            session.add(LoginSession(token_hash=hashlib.sha256(token.encode()).hexdigest(), username=account.username, expires_at=expires))
            store.audit(session, head, "login_success", account.username, {"expires_at": expires})
            result = {"token": token, "expires_at": expires, "username": account.username, "role": account.role}
    return result


def resolve(store, token):
    hashed = hashlib.sha256(token.encode()).hexdigest()
    with Session(store.engine) as session:
        record = session.get(LoginSession, hashed)
        if record and record.expires_at > time.time():
            account = session.get(Account, record.username)
            if account and not account.disabled:
                return Principal(account.username, account.role)
    return None


def revoke(store, token, actor):
    with store.transaction() as (session, head):
        record = session.get(LoginSession, hashlib.sha256(token.encode()).hexdigest())
        if record:
            session.delete(record)
        store.audit(session, head, "session_revoked", actor, {})
