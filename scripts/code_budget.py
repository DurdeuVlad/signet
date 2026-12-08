"""Check GitHub PR additions without executing PR-supplied code."""
import base64
import json
import os
import sys
import urllib.request

LIMIT = 500
DOC_EXTENSIONS = ('.md', '.markdown', '.rst', '.txt')
DOC_DIRS = ('docs/', 'rust-specs/', 'checklists/')


def documentation(path):
    return path.lower().endswith(DOC_EXTENSIONS) and (
        '/' not in path or path.startswith(DOC_DIRS))


def calculate(files, read_blob):
    total = 0
    for item in files:
        path, status = item['filename'], item['status']
        if documentation(path) or status == 'removed':
            continue
        added = item['additions']
        if not isinstance(added, int) or added < 0:
            raise ValueError('invalid addition count')
        previous = item.get('previous_filename', '')
        if 'patch' not in item or (status == 'renamed' and documentation(previous)):
            content = read_blob(item['sha'])
            if b'\0' in content:
                raise ValueError('binary counted file: ' + path)
            content.decode('utf-8')
            added = max(added, len(content.splitlines()))
        total += added
    return total


def main():
    repository = os.environ['GITHUB_REPOSITORY']
    with open(os.environ['GITHUB_EVENT_PATH'], encoding='utf-8') as event_file:
        pr = json.load(event_file)['pull_request']
    api = os.environ.get('GITHUB_API_URL', 'https://api.github.com')
    token = os.environ['GITHUB_TOKEN']

    def get(path):
        request = urllib.request.Request(api + path, headers={
            'Authorization': 'Bearer ' + token,
            'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28',
        })
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)

    expected = pr['changed_files']
    if expected >= 3000:
        raise ValueError('diff is at or above GitHub API file limit')
    def unchanged():
        current = get(f'/repos/{repository}/pulls/{pr["number"]}')
        if (current['head']['sha'] != pr['head']['sha'] or
                current['base']['sha'] != pr['base']['sha'] or
                current['changed_files'] != expected):
            raise ValueError('PR changed during check; rerun required')

    unchanged()
    files = []
    for page in range(1, 32):
        batch = get(f'/repos/{repository}/pulls/{pr["number"]}/files?per_page=100&page={page}')
        if not isinstance(batch, list):
            raise ValueError('unexpected API response')
        files.extend(batch)
        if len(batch) < 100:
            break
    if len(files) != expected or len({f['filename'] for f in files}) != expected:
        raise ValueError('incomplete or inconsistent PR file list')

    def blob(sha):
        result = get(f'/repos/{repository}/git/blobs/{sha}')
        if result.get('encoding') != 'base64':
            raise ValueError('blob content unavailable')
        return base64.b64decode(result['content'], validate=False)

    count = calculate(files, blob)
    unchanged()
    print(f'Counted additions: {count}; maximum: {LIMIT}')
    return 0 if count <= LIMIT else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'Code budget check failed closed: {type(exc).__name__}: {exc}', file=sys.stderr)
        sys.exit(1)
