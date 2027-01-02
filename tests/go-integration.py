#!/usr/bin/env python3
"""Run race-enabled Go tests against an isolated PostgreSQL container.

The container also runs the complete generated matrix tests without the race
detector, the same set the "Complete matrix tests without race" GitHub job
runs, so the local full gate keeps every matrix case.
"""
import os
import secrets
import shlex
import subprocess
import sys
import time
from pathlib import Path

import matrix_tests
import test_networks

root = Path(__file__).resolve().parents[1]
matrix_pattern = matrix_tests.pattern()
name = 'aegis-go-' + secrets.token_hex(4)
rate_image = os.environ.get('AEGIS_TEST_RATE_STATE_IMAGE', '')
rate_name = name + '-rates'
rate_password = secrets.token_urlsafe(24)
def run(*args, timeout=60, **kwargs):
    return subprocess.run(args, check=True, timeout=timeout, **kwargs)
def execute_docker(arguments, timeout=60):
    """Run one Docker command for the shared network helper."""
    return subprocess.run(['docker', *arguments], text=True, capture_output=True,
                          timeout=timeout, check=False)
def cleanup():
    """Remove the containers and network this run created."""
    for container in (rate_name, name):
        removed = subprocess.run(['docker', 'rm', '-f', container], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, timeout=60)
        if removed.returncode not in (0, 1):
            print(f"warning: could not remove container {container}: {removed.returncode}",
                  file=sys.stderr)
    removed = subprocess.run(['docker', 'network', 'rm', name], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, timeout=60)
    if removed.returncode not in (0, 1):
        print(f"warning: could not remove network {name}: {removed.returncode}", file=sys.stderr)
unregister = test_networks.register_cleanup(cleanup)
try:
    subnet = test_networks.create_network(name, execute=execute_docker)
    print(f'isolated test network {name} uses {subnet}', flush=True)
    run('docker', 'run', '-d', '--name', name, '--network', name, '--network-alias', 'db', '-e', 'POSTGRES_USER=aegis_waf', '-e', 'POSTGRES_DB=testdb', '-e', 'POSTGRES_HOST_AUTH_METHOD=trust', '--tmpfs', '/var/lib/postgresql', 'postgres:18-alpine', stdout=subprocess.DEVNULL)
    if rate_image:
        rate_args = (['--requirepass=' + rate_password, '--proactor_threads=1', '--maxmemory=512mb']
                     if 'dragonfly' in rate_image else
                     ['redis-server', '--requirepass', rate_password, '--save', '', '--appendonly', 'no', '--maxmemory', '128mb', '--maxmemory-policy', 'noeviction'])
        run('docker', 'run', '-d', '--name', rate_name, '--network', name, '--network-alias', 'rates', rate_image, *rate_args, stdout=subprocess.DEVNULL)
    for _ in range(60):
        if subprocess.run(['docker', 'exec', name, 'pg_isready', '-U', 'aegis_waf', '-d', 'testdb'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode == 0:
            break
        time.sleep(0.5)
    else:
        raise RuntimeError('PostgreSQL did not start')
    # The race suite takes 15 to 35 minutes on a slow runner, so the Go timeout
    # is 45 minutes. The 75-minute outer limit leaves room for the matrix run,
    # vet and the toolchain install after a stuck run dumps its goroutines.
    run('docker', 'run', '--rm', '--network', name, '-v', f'{root}:/src:ro', '-w', '/src', '-e', 'TEST_DATABASE_URL=postgres://aegis_waf@db:5432/testdb?sslmode=disable', *(['-e', 'TEST_REDIS_ADDRESS=rates:6379', '-e', 'TEST_REDIS_PASSWORD=' + rate_password] if rate_image else []), 'golang:1.26-alpine', 'sh', '-c', 'apk add --no-cache gcc musl-dev >/dev/null && go test -race -count=1 -timeout=45m ./... && go test -count=1 -timeout=15m ./internal/app -run ' + shlex.quote(matrix_pattern) + ' && go vet ./...', timeout=75 * 60)
finally:
    unregister()
    cleanup()
