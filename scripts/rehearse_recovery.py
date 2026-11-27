"""Local SQLite recovery rehearsal; never replaces a working database.

Produces an unencrypted private local backup. Production PostgreSQL encrypted
off-host backup/restore must be validated separately on the deployment platform.
"""
import argparse,hashlib,hmac,json,sqlite3,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from sqlalchemy import delete
from sentinelx.store import Store,canonical,now
from sentinelx.models import LoginSession
from sentinelx.checkpoints import sign_checkpoint,verify_checkpoint


def rehearse(source,directory,key):
    source=source.resolve();directory=directory.resolve()
    if not source.is_file() or len(key)<32:raise ValueError('Existing SQLite source and independent 32+ character key required')
    directory.mkdir(parents=True,exist_ok=False,mode=0o700)
    backup=directory/'snapshot.db';restored=directory/'recovered.db';timer=time.perf_counter()
    with sqlite3.connect(source.as_uri()+'?mode=ro',uri=True) as src,sqlite3.connect(backup) as dst:src.backup(dst)
    store=Store('sqlite:///'+backup.as_posix());verified=store.verify()
    if not verified['valid']:raise ValueError('Snapshot integrity failed')
    anchor=sign_checkpoint(verified['checkpoint'],key);store.engine.dispose()
    snapshot_hash=hashlib.sha256(backup.read_bytes()).hexdigest()
    manifest={'created_at':now(),'database_sha256':snapshot_hash,'checkpoint':anchor,'scope':'Local SQLite snapshot; not encrypted/off-host production backup'}
    signature=hmac.new(key.encode(),canonical(manifest),hashlib.sha256).hexdigest()
    (directory/'manifest.json').write_text(json.dumps({'manifest':manifest,'signature':signature},indent=2),encoding='utf-8')
    # Restore accepts only an authenticated complete snapshot, into a new path.
    saved=json.loads((directory/'manifest.json').read_text())
    if not hmac.compare_digest(saved['signature'],hmac.new(key.encode(),canonical(saved['manifest']),hashlib.sha256).hexdigest()):raise ValueError('Manifest signature mismatch')
    raw=backup.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=saved['manifest']['database_sha256']:raise ValueError('Snapshot checksum mismatch')
    with restored.open('xb') as output:output.write(raw)
    recovered=Store('sqlite:///'+restored.as_posix());checkpoint=verify_checkpoint(saved['manifest']['checkpoint'],key)
    if not recovered.verify(checkpoint)['valid']:raise ValueError('Restored evidence failed verification')
    with recovered.transaction() as (s,h):
        s.execute(delete(LoginSession));recovered.audit(s,h,'recovery_sessions_invalidated','operator:recovery',{'reason':'Force reauthentication after restore'})
    final=recovered.verify(checkpoint);recovered.engine.dispose()
    result={'valid':final['valid'],'evidence_count':final['evidence_count'],'restored_sessions_invalidated':True,
            'elapsed_seconds':time.perf_counter()-timer,'snapshot_sha256':snapshot_hash,
            'limits':['SQLite only','Local unencrypted files; apply restrictive host ACLs','No production RPO/RTO claim','Does not validate cloud identity or PostgreSQL restore']}
    (directory/'report.json').write_text(json.dumps(result,indent=2),encoding='utf-8');return result


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--database',type=Path,required=True);p.add_argument('--destination',type=Path,required=True);p.add_argument('--key-file',type=Path,required=True);a=p.parse_args()
    print(json.dumps(rehearse(a.database,a.destination,a.key_file.read_text(encoding='utf-8').strip()),indent=2))
