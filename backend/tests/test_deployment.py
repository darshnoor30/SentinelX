import importlib.util
from pathlib import Path

spec=importlib.util.spec_from_file_location('provision',Path(__file__).resolve().parents[2]/'scripts/provision_tenant.py')
provision=importlib.util.module_from_spec(spec);spec.loader.exec_module(provision)


def manifest():
    return {'SX_TENANT_ID':'org-alpha','SX_DOMAIN':'alpha.example.com','SX_SECRET_DIR':'/srv/sentinelx/secrets',
            'OIDC_ISSUER':'https://identity.example.com/tenant','OIDC_CLIENT_ID':'client-id',
            'OIDC_EMAIL_DOMAIN':'example.com','OIDC_ALLOWED_GROUP':'organization-group',
            **{key:'registry.example.com/image@sha256:'+'a'*64 for key in provision.IMAGES}}


def test_manifest_requires_immutable_images_and_restricted_identity():
    values=manifest();assert provision.validate(values,False)==[]
    for key,value in [('API_IMAGE','image:latest'),('OIDC_ALLOWED_GROUP','*'),('SX_DOMAIN','replace.invalid'),
                      ('OIDC_ISSUER','http://identity.example.com'),('OIDC_CLIENT_ID','${INJECTED}'),
                      ('SX_SECRET_DIR','/srv/secrets\nAPI_IMAGE=evil')]:
        assert provision.validate({**values,key:value},False)


def test_missing_secret_files_fail_closed(tmp_path):
    values={**manifest(),'SX_SECRET_DIR':str(tmp_path)}
    assert any('Missing secret file' in error for error in provision.validate(values))
