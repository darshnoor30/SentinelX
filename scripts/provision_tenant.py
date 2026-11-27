"""Generate private tenant secrets and validate a deployment manifest; never deploy.

Linux host permissions are checked before a public deployment is approved by this
preflight. Provider credentials must be supplied through an existing local file.
"""
import argparse
import json
import os
import re
import secrets
import stat
from pathlib import Path
from urllib.parse import urlsplit

IMAGES=('API_IMAGE','CONSOLE_IMAGE','POSTGRES_IMAGE','CADDY_IMAGE','OIDC_PROXY_IMAGE')
SECRET_NAMES=('database_url','db_root_password','db_app_password','checkpoint_key','oidc_client_secret','oidc_cookie_secret')


def validate(values,require_files=True):
    errors=[]
    for key,value in values.items():
        if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_./:@+-]+',value):
            errors.append(key+' must contain a nonempty deployment identifier without whitespace or interpolation')
    if not re.fullmatch(r'[a-z][a-z0-9-]{2,39}',values.get('SX_TENANT_ID','')):errors.append('Invalid organization ID')
    domain=values.get('SX_DOMAIN','')
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',domain) or '.' not in domain or domain.endswith(('.test','.invalid','.localhost')):errors.append('A real organization domain is required')
    for name in IMAGES:
        if not re.fullmatch(r'[^\s]+@sha256:[a-f0-9]{64}',values.get(name,'')):errors.append(name+' must use an immutable tested digest')
    issuer=urlsplit(values.get('OIDC_ISSUER',''))
    if issuer.scheme!='https' or not issuer.netloc or issuer.username or issuer.password or issuer.query or issuer.fragment:errors.append('Valid HTTPS issuer required')
    for key in ('OIDC_CLIENT_ID','OIDC_EMAIL_DOMAIN','OIDC_ALLOWED_GROUP'):
        if not values.get(key) or '*' in values[key] or ',' in values[key]:errors.append(key+' must restrict a single organization')
    if require_files:
        folder=Path(values.get('SX_SECRET_DIR',''))
        if not folder.is_absolute() or not folder.is_dir():errors.append('Absolute private secret directory required')
        else:
            if os.name!='posix':errors.append('Public deployment permission validation requires Linux')
            elif stat.S_IMODE(folder.stat().st_mode)&0o077:errors.append('Secret directory must be private (0700)')
            for name in SECRET_NAMES:
                p=folder/name
                if not p.is_file():errors.append('Missing secret file: '+name)
            cookie=folder/'oidc_cookie_secret'
            if cookie.is_file() and len(cookie.read_bytes())!=32:errors.append('Cookie secret must contain exactly 32 raw bytes')
    return errors


def main():
    parser=argparse.ArgumentParser();sub=parser.add_subparsers(dest='command',required=True)
    init=sub.add_parser('secrets');init.add_argument('--directory',type=Path,required=True);init.add_argument('--oidc-secret-file',type=Path,required=True)
    check=sub.add_parser('check');check.add_argument('--manifest',type=Path,required=True)
    env=sub.add_parser('env');env.add_argument('--manifest',type=Path,required=True);env.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.command in {'check','env'}:
        values=json.loads(args.manifest.read_text(encoding='utf-8'));errors=validate(values)
        if errors:raise SystemExit('\n'.join(errors))
        if args.command=='env':
            keys=('SX_TENANT_ID','SX_DOMAIN','SX_SECRET_DIR','OIDC_ISSUER','OIDC_CLIENT_ID','OIDC_EMAIL_DOMAIN','OIDC_ALLOWED_GROUP')+IMAGES
            with args.output.open('x',encoding='utf-8',newline='\n') as output:
                output.write(''.join(key+'='+values[key]+'\n' for key in keys))
        print('Static preflight passed. This does not validate TLS, SSO membership, image safety, load or restore behavior.')
        return
    credential=args.oidc_secret_file.read_text(encoding='utf-8').strip()
    if not credential:raise SystemExit('Provider client secret is empty')
    directory=args.directory.resolve();directory.mkdir(mode=0o700,parents=True,exist_ok=False)
    password=secrets.token_urlsafe(48)
    contents={'db_root_password':secrets.token_urlsafe(48),'db_app_password':password,
              'database_url':'postgresql+psycopg://sentinelx_app:'+password+'@db/sentinelx',
              'checkpoint_key':secrets.token_urlsafe(48),'oidc_client_secret':credential}
    for name,value in contents.items():(directory/name).write_text(value,encoding='utf-8')
    (directory/'oidc_cookie_secret').write_bytes(secrets.token_bytes(32))
    if os.name=='posix':
        directory.chmod(0o700)
        # Non-root containers read bind-mounted secrets. Parent directory protects host access.
        for p in directory.iterdir():p.chmod(0o444)
    print('Created private secrets. No credentials printed. Store checkpoint key independently and validate Linux permissions before deployment.')


if __name__=='__main__':main()
