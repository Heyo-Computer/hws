"""Check a fresh fleet smoke run against every requested Services ingress.

Use one pinned job named observe-REGION per expected execution region. Run this
after the jobs finish, with the rollout start time (UTC) as --since. Credentials
are CI secret references exposed to this step as CI_READ_TOKEN and OBS_READ_TOKEN.
The verifier is read-only; rerunning it never submits jobs or restarts services.
"""

import argparse
from datetime import datetime, timezone
import json
import os
import re
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def get(origin, path, token):
    parts = urlsplit(origin)
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.path or parts.query or parts.fragment:
        raise ValueError('expected an HTTPS origin without a path or credentials')
    req = Request(origin + path, headers={'Origin': origin, 'Authorization': 'Bearer ' + token})
    with build_opener(NoRedirect).open(req, timeout=20) as response:
        return json.load(response)


def check(run_id, since, regions, run, views, environment):
    info = run['run']
    created = datetime.fromisoformat(info['created_at'])
    if info['id'] != run_id or created < since or info['status'] != 'success' or not info['finished']:
        raise ValueError('expected a successful run created after rollout started')
    jobs = run['jobs']
    if len(jobs) != len(regions) or {j['key'] for j in jobs} != {'observe-' + r for r in regions}:
        raise ValueError('the smoke run must contain one pinned job per expected region')
    for origin, view in views.items():
        if view['service'] != 'ci-runner' or view['environment'] != environment or view['partial'] or view['missing']:
            raise ValueError(f'{origin}: missing or partial {environment} runner view')
        for job in jobs:
            region = job['key'][len('observe-'):]
            sandbox = job['sandbox_id']
            if job['status'] != 'success' or job['carried_from'] or not sandbox:
                raise ValueError(f'{region}: no fresh successful sandbox execution')
            messages = {f"Runner {action} {sandbox} for run {run_id}, job {job['key']}" for action in ('acquired', 'reused')}
            if not any(line['region'] == region and line['deployment'] == 'ci-runner-' + region and
                       line['message'] in messages and line['ts'] >= int(created.timestamp() * 1000) for line in view['logs']):
                raise ValueError(f'{origin}: missing {region} assignment for {sandbox}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', choices=['staging', 'production'], required=True)
    parser.add_argument('--ci', required=True)
    parser.add_argument('--admin', action='append', required=True, help='repeat for every dashboard ingress')
    parser.add_argument('--region', action='append', required=True, help='expected runner region')
    parser.add_argument('--run', required=True)
    parser.add_argument('--since', required=True, help='ISO timestamp with timezone of rollout start')
    args = parser.parse_args()
    since = datetime.fromisoformat(args.since)
    if since.tzinfo is None or since > datetime.now(timezone.utc) or not re.fullmatch(r'[\w-]+', args.run):
        parser.error('invalid run ID or rollout start time')
    run = get(args.ci, '/api/runs/' + args.run, os.environ['CI_READ_TOKEN'])
    path = '/namespaces/default/plugins/obs/api/services/ci-runner?window=1h&environment=' + args.environment
    views = {origin: get(origin, path, os.environ['OBS_READ_TOKEN']) for origin in args.admin}
    check(args.run, since, set(args.region), run, views, args.environment)
    print(f'{args.run}: verified {len(run["jobs"])} runner assignments at {", ".join(views)}')


if __name__ == '__main__':
    try:
        main()
    except (HTTPError, OSError, ValueError, KeyError) as exc:
        sys.exit(str(exc))
