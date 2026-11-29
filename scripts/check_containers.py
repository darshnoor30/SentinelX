"""Disposable CI integration rehearsal against the exact runtime images.

Creates only uniquely named containers/networks/volumes and removes those names.
Uses synthetic telemetry and loopback HTTP; never accepts a production endpoint.
"""
import concurrent.futures
import json
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path


def run():
    prefix = 'sx-check-' + secrets.token_hex(5)
    containers, volumes = [], []
    checks = []
    token_a, token_b = secrets.token_urlsafe(40), secrets.token_urlsafe(40)
    viewer = secrets.token_urlsafe(40)

    def docker(*args):
        result = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=180)
        if result.returncode:
            # Do not include command arguments: they can contain disposable credentials.
            raise RuntimeError('Docker operation failed: ' + args[0] + '\n' + result.stderr[-3000:])
        return result.stdout.strip()

    def request(port, route, token=None, body=None):
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        req = urllib.request.Request(f'http://127.0.0.1:{port}{route}',
            data=json.dumps(body).encode() if body is not None else None, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as response:
                raw = response.read()
                return response.status, json.loads(raw) if raw.startswith(b'{') else raw.decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()

    def ready(port):
        for _ in range(90):
            try:
                if request(port, '/health')[0] == 200:
                    return
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(1)
        raise AssertionError('Runtime startup timed out')

    try:
        docker('network', 'create', prefix)
        for suffix, port, token in [('alpha', 18080, token_a), ('beta', 18081, token_b)]:
            name = prefix + '-' + suffix
            volume = name + '-data'
            volumes.append(volume)
            docker('volume', 'create', volume)
            docker('run', '--rm', '--user', '0', '-v', volume + ':/data',
                   'sentinelx-api:ci', 'chown', '10001:10001', '/data')
            containers.append(name)
            docker('run', '-d', '--name', name, '--network', prefix,
                   '--network-alias', 'api' if suffix == 'alpha' else 'api-beta',
                   '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                   '--tmpfs', '/tmp', '-v', volume + ':/data', '-p', f'127.0.0.1:{port}:8000',
                   '-e', 'DATABASE_URL=sqlite:////data/runtime.db',
                   '-e', 'SX_TENANT_ID=org-' + suffix,
                   '-e', 'SX_ALLOWED_HOSTS=localhost,127.0.0.1,api,api-beta',
                   '-e', 'SX_ADMIN_TOKEN=' + token, '-e', 'SX_VIEWER_TOKEN=' + (viewer if suffix == 'alpha' else secrets.token_urlsafe(40)),
                   '-e', 'SX_ANALYST_TOKEN=' + secrets.token_urlsafe(40), 'sentinelx-api:ci')
            ready(port)
            assert docker('exec', name, 'id', '-u') == '10001'
        checks.append('Both exact API images start non-root with read-only root filesystems')
        assert request(18080, '/api/v1/overview')[0] == 401
        assert request(18081, '/api/v1/overview', token_a)[0] == 401
        assert request(18080, '/api/v1/overview', token_b)[0] == 401
        event = {'event_id': 'runtime-0', 'source': 'container-ci', 'event_type': 'authentication',
                 'action': 'login_failed', 'timestamp': '2026-01-01T00:00:00+00:00',
                 'user': 'fixture', 'asset_id': 'fixture-host', 'source_ip': '192.0.2.10', 'metadata': {}}
        assert request(18080, '/api/v1/events', viewer, event)[0] == 403
        checks.append('Anonymous, foreign-administrator and viewer-write requests are rejected')
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            responses = list(pool.map(lambda i: request(18080, '/api/v1/events', token_a,
                {**event, 'event_id': f'runtime-{i}'}), range(16)))
        assert all(code == 201 for code, _ in responses)
        assert request(18080, '/api/v1/events', token_a, event)[1]['duplicate']
        assert request(18081, '/api/v1/overview', token_b)[1]['counts']['events'] == 0
        docker('restart', containers[0])
        ready(18080)
        integrity = request(18080, '/api/v1/integrity', token_a)[1]
        assert integrity['valid'] and integrity['evidence_count'] == 16
        checks.append('Concurrent intake, duplicate handling, separate stores and restart preserve 16 events')
        for _ in range(45):
            if request(18080, '/api/v1/processing', token_a)[1]['pending_events'] == 0:
                break
            time.sleep(1)
        else:
            raise AssertionError('Background queue did not drain')
        checks.append('Background processing drains persisted evidence after restart')
        console = prefix + '-console'
        containers.append(console)
        docker('run', '-d', '--name', console, '--network', prefix, '--read-only',
               '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--tmpfs', '/tmp',
               '-p', '127.0.0.1:13000:3000', 'sentinelx-console:ci')
        for _ in range(60):
            try:
                if request(13000, '/')[0] == 200:
                    break
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(1)
        else:
            raise AssertionError('Console startup timed out')
        assert request(13000, '/api/v1/overview')[0] == 401
        assert request(13000, '/api/v1/overview', token_a)[1]['counts']['events'] == 16
        assert docker('exec', console, 'id', '-u') != '0'
        checks.append('Non-root standalone console serves HTTP and proxies authenticated requests')
        Path('reports').mkdir(exist_ok=True)
        Path('reports/container-runtime.json').write_text(json.dumps({
            'passed': checks, 'api_image': docker('image', 'inspect', '--format', '{{.Id}}', 'sentinelx-api:ci'),
            'console_image': docker('image', 'inspect', '--format', '{{.Id}}', 'sentinelx-console:ci'),
            'scope': 'Synthetic SQLite runtime integration; not real SSO, production isolation certification or a load benchmark'
        }, indent=2))
        print(json.dumps({'passed': checks}, indent=2))
    finally:
        for name in reversed(containers):
            subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        for volume in volumes:
            subprocess.run(['docker', 'volume', 'rm', volume], capture_output=True)
        subprocess.run(['docker', 'network', 'rm', prefix], capture_output=True)


if __name__ == '__main__':
    run()
