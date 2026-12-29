#!/usr/bin/env python3
"""Verify four official public assets using bounded, resumable HTTPS ranges.

Importing this module performs no file, account or network operation. Temporary
redirect URLs stay in memory. Public output contains fixed identifiers only.
"""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import time
from urllib import error, parse, request
import uuid

ROOT = Path(__file__).resolve().parent
REPOSITORY = 'itzhaolei/quota-bubble'
WORKERS = 4
MAX_ASSET_SIZE = 512 * 1024 * 1024
MAX_ATTEMPTS = 20
REQUEST_SECONDS = 120
CHUNK = 64 * 1024
FINAL_HOSTS = {'release-assets.githubusercontent.com', 'objects.githubusercontent.com'}
ALLOWED_HOSTS = FINAL_HOSTS | {'github.com'}


class Failure(Exception):
    """A fixed safe identifier, never a transport exception or remote URL."""


class Transient(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def regular(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'unsafe_local_file')
    return info


def directory(path):
    if not path.exists():
        path.mkdir(mode=0o700)
    need(path.is_dir() and not path.is_symlink(), 'unsafe_local_directory')


def digest(path, length=None, offset=0):
    regular(path)
    result, remaining = hashlib.sha256(), length
    with path.open('rb') as stream:
        stream.seek(offset)
        while remaining is None or remaining:
            block = stream.read(CHUNK if remaining is None else min(CHUNK, remaining))
            if not block:
                break
            result.update(block)
            if remaining is not None:
                remaining -= len(block)
    need(remaining in (None, 0), 'local_checkpoint_truncated')
    return result.hexdigest()


def read_json(path):
    need(regular(path).st_size < 1024 * 1024, 'metadata_too_large')
    def pairs(rows):
        out = {}
        for key, value in rows:
            need(key not in out, 'duplicate_metadata_key')
            out[key] = value
        return out
    try:
        value = json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=pairs)
    except (ValueError, UnicodeError):
        raise Failure('invalid_metadata') from None
    need(isinstance(value, dict), 'invalid_metadata')
    return value


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def write_json(path, value, *, replace=False):
    temporary = path.with_name('.' + path.name + '.' + uuid.uuid4().hex + '.tmp')
    try:
        with temporary.open('xb') as stream:
            stream.write(canonical(value))
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(0o600)
        if replace:
            regular(path)
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
            temporary.unlink()
    finally:
        if temporary.exists():
            temporary.unlink()


def header(headers, name, *, required=False):
    values = headers.get_all(name) if hasattr(headers, 'get_all') else [
        value for key, value in headers.items() if key.lower() == name.lower()]
    values = values or []
    need(len(values) <= 1, 'duplicate_response_header')
    value = values[0].strip() if values else ''
    need(not required or bool(value), 'required_response_header_missing')
    need('\r' not in value and '\n' not in value, 'invalid_response_header')
    return value


def secure_host(url):
    try:
        parsed = parse.urlsplit(url)
        valid = parsed.scheme == 'https' and not parsed.username and not parsed.password and parsed.port in (None, 443)
    except ValueError:
        valid = False
    need(valid and parsed.hostname in ALLOWED_HOSTS and not parsed.fragment, 'untrusted_redirect_target')
    return parsed.hostname


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class HTTPResponse:
    def __init__(self, response, host):
        self.status, self.headers, self.final_host = response.status, response.headers, host
        self._response = response

    def read(self, count):
        return self._response.read(count)

    def close(self):
        self._response.close()


class Transport:
    """Unauthenticated HTTPS; no URL in argv, output, files or exception text."""
    def request(self, method, url, headers):
        # Preserve the user's existing system/environment proxy configuration.
        opener = request.build_opener(_NoRedirect())
        for _ in range(6):
            host = secure_host(url)
            try:
                response = opener.open(request.Request(url, method=method, headers=headers), timeout=30)
            except error.HTTPError as caught:
                response = caught
            except (OSError, error.URLError, http.client.HTTPException):
                raise Transient() from None
            if response.status not in (301, 302, 303, 307, 308):
                return HTTPResponse(response, host)
            try:
                url = parse.urljoin(url, header(response.headers, 'Location', required=True))
                secure_host(url)
            finally:
                response.close()
        raise Failure('too_many_redirects')


class Backoff:
    def __init__(self, *, clock=time.monotonic, sleep=time.sleep):
        self.clock, self.sleep = clock, sleep
        self.lock, self.stopped = threading.Lock(), threading.Event()
        self.until = 0

    def wait(self):
        while True:
            need(not self.stopped.is_set(), 'verification_stopped')
            with self.lock:
                delay = self.until - self.clock()
            if delay <= 0:
                return
            self.sleep(min(delay, 1))

    def defer(self, delay):
        need(delay >= 0, 'invalid_backoff')
        if delay > 120:
            self.stopped.set()
            raise Failure('server_requested_long_pause')
        with self.lock:
            self.until = max(self.until, self.clock() + delay)


def release_plan(state, proof):
    need(state.get('published') is True and state.get('phase') == 'published', 'published_release_required')
    version, source = state.get('version'), state.get('source_commit')
    need(isinstance(version, str) and re.fullmatch(r'5\.0\.[0-9]+', version) and
         isinstance(source, str) and re.fullmatch(r'[0-9a-f]{40}', source), 'invalid_release_binding')
    need(proof.get('version') == version and proof.get('source') == source, 'draft_proof_binding_mismatch')
    expected = {f'QuotaBubble-{version}-{suffix}' for suffix in
                ('macOS.dmg', 'macOS-Installer.zip', 'Windows-Setup.exe', 'Windows.zip')}
    rows, assets = proof.get('assets'), {}
    need(isinstance(rows, list) and len(rows) == 4, 'exact_four_assets_required')
    for row in rows:
        need(isinstance(row, dict) and row.get('name') in expected and row['name'] not in assets,
             'unexpected_or_duplicate_asset')
        need(type(row.get('size')) is int and WORKERS <= row['size'] <= MAX_ASSET_SIZE and
             isinstance(row.get('sha256'), str) and re.fullmatch(r'[0-9a-f]{64}', row['sha256']), 'invalid_asset_fingerprint')
        name = row['name']
        assets[name] = dict(name=name, size=row['size'], sha256=row['sha256'],
            url=f'https://github.com/{REPOSITORY}/releases/download/v{version}/{name}')
    need(set(assets) == expected, 'exact_four_assets_required')
    return dict(schemaVersion=1, version=version, source_commit=source, workers=WORKERS,
                assets=[assets[name] for name in sorted(assets)])


def bounds_for(asset):
    return [(i * asset['size'] // WORKERS, (i + 1) * asset['size'] // WORKERS - 1) for i in range(WORKERS)]


def validate_responses(rows, begin, end, committed):
    need(isinstance(rows, list) and len(rows) <= MAX_ATTEMPTS, 'invalid_range_provenance')
    cursor = begin
    for row in rows:
        need(isinstance(row, dict) and set(row) == {'begin', 'end', 'received', 'http_status'} and
             type(row.get('begin')) is int and row['begin'] == cursor and row.get('end') == end and
             row.get('http_status') == 206 and type(row.get('received')) is int and
             0 < row['received'] <= end - cursor + 1, 'invalid_range_provenance')
        cursor += row['received']
    need(cursor == begin + committed, 'invalid_range_provenance')


class Verifier:
    def __init__(self, folder, plan, *, transport=None, backoff=None, progress=None):
        self.folder, self.plan = folder, plan
        self.transport, self.backoff = transport or Transport(), backoff or Backoff()
        self.progress = progress or (lambda message: None)
        directory(folder)
        self.cache = folder / '.ranges'
        directory(self.cache)
        path = self.cache / 'plan.json'
        if path.exists():
            need(read_json(path) == plan, 'range_plan_identity_changed')
        else:
            write_json(path, plan)
        self.plan_sha = hashlib.sha256(canonical(plan)).hexdigest()

    def open(self, method, url, headers, attempt):
        self.backoff.wait()
        response = self.transport.request(method, url, {
            'Accept-Encoding': 'identity', 'User-Agent': 'MapleAI-public-release-verification', **headers})
        try:
            retry_after = header(response.headers, 'Retry-After') if response.status == 403 else ''
        except Exception:
            response.close()
            raise
        if response.status in (429, 502, 503, 504) or (response.status == 403 and retry_after):
            try:
                delay = header(response.headers, 'Retry-After')
                if delay:
                    if re.fullmatch(r'\d+', delay):
                        delay = int(delay)
                    else:
                        from email.utils import parsedate_to_datetime
                        try:
                            delay = max(0, parsedate_to_datetime(delay).timestamp() - time.time())
                        except (TypeError, ValueError, OverflowError):
                            raise Failure('invalid_retry_after') from None
                else:
                    delay = min(60, 2 ** min(attempt + 1, 6))
                self.backoff.defer(max(1, delay))
            finally:
                response.close()
            raise Transient()
        if response.final_host not in FINAL_HOSTS:
            response.close()
            raise Failure('untrusted_final_host')
        return response

    def identity(self, asset):
        for attempt in range(6):
            response = None
            try:
                response = self.open('HEAD', asset['url'], {}, attempt)
                need(response.status == 200, 'public_head_not_200')
                size = header(response.headers, 'Content-Length', required=True)
                need(size.isdigit() and int(size) == asset['size'], 'public_asset_size_changed')
                etag, modified = header(response.headers, 'ETag'), header(response.headers, 'Last-Modified')
                need((etag and not etag.startswith('W/')) or modified, 'stable_http_validator_required')
                need(not etag or re.fullmatch(r'"[A-Za-z0-9._:-]{1,200}"', etag), 'weak_or_invalid_http_validator')
                if modified:
                    need(re.fullmatch(r'[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT', modified),
                         'invalid_last_modified_validator')
                need(header(response.headers, 'Content-Encoding') in ('', 'identity'), 'encoded_response_rejected')
                return dict(size=asset['size'], etag=etag, last_modified=modified, final_host=response.final_host)
            except Transient:
                self.backoff.defer(min(8, 2 ** attempt))
            finally:
                if response is not None:
                    response.close()
        raise Failure('public_head_retry_budget_exhausted')

    def validate_range(self, response, identity, begin, end):
        need(response.status == 206, 'range_response_not_206')  # Close 200 without reading its body.
        match = re.fullmatch(r'bytes (\d+)-(\d+)/(\d+)', header(response.headers, 'Content-Range', required=True))
        need(match and tuple(map(int, match.groups())) == (begin, end, identity['size']), 'content_range_mismatch')
        length = header(response.headers, 'Content-Length', required=True)
        need(length.isdigit() and int(length) == end - begin + 1, 'range_content_length_mismatch')
        need(header(response.headers, 'Content-Encoding') in ('', 'identity'), 'encoded_response_rejected')
        need(response.final_host == identity['final_host'] and
             header(response.headers, 'ETag') == identity['etag'] and
             header(response.headers, 'Last-Modified') == identity['last_modified'], 'public_asset_identity_changed')

    def save_part(self, path, meta, binding, responses):
        count = regular(path).st_size
        validate_responses(responses, binding['begin'], binding['end'], count)
        write_json(meta, {**binding, 'committed_bytes': count, 'sha256': digest(path),
                          'responses': responses}, replace=meta.exists())

    def part(self, asset, identity, cache, index, begin, end):
        path, meta = cache / f'part-{index}', cache / f'part-{index}.json'
        binding = dict(schemaVersion=1, plan_sha256=self.plan_sha, asset=asset['name'], index=index,
                       begin=begin, end=end, identity=identity)
        responses = []
        if meta.exists():
            saved = read_json(meta)
            need(set(saved) == set(binding) | {'committed_bytes', 'sha256', 'responses'} and
                 all(saved.get(k) == value for k, value in binding.items()) and
                 type(saved.get('committed_bytes')) is int and 0 <= saved['committed_bytes'] <= end - begin + 1,
                 'range_checkpoint_binding_mismatch')
            committed, responses = saved['committed_bytes'], saved['responses']
            validate_responses(responses, begin, end, committed)
            need(regular(path).st_size >= committed and digest(path, committed) == saved.get('sha256'), 'range_checkpoint_digest_mismatch')
            if path.stat().st_size != committed:
                with path.open('r+b') as stream:
                    stream.truncate(committed)
        else:
            need(not os.path.lexists(path), 'unbound_range_part_rejected')
            with path.open('xb') as stream:
                stream.flush()
                os.fsync(stream.fileno())
            path.chmod(0o600)
            self.save_part(path, meta, binding, responses)
        for attempt in range(MAX_ATTEMPTS):
            offset = regular(path).st_size
            if offset == end - begin + 1:
                return path
            start, response, validated, retain = begin + offset, None, False, False
            try:
                response = self.open('GET', asset['url'], {'Range': f'bytes={start}-{end}',
                    'If-Range': identity['etag'] or identity['last_modified']}, attempt)
                self.validate_range(response, identity, start, end)
                validated = True
                received, expected, started = 0, end - start + 1, time.monotonic()
                with path.open('ab') as stream:
                    try:
                        while True:
                            need(not self.backoff.stopped.is_set(), 'verification_stopped')
                            if time.monotonic() - started > REQUEST_SECONDS:
                                raise Transient()
                            try:
                                block = response.read(min(CHUNK, expected - received + 1))
                            except (OSError, EOFError, http.client.HTTPException):
                                raise Transient() from None
                            if not block:
                                break
                            need(isinstance(block, bytes) and len(block) <= expected - received, 'range_body_too_large')
                            stream.write(block)
                            received += len(block)
                    finally:
                        stream.flush()
                        os.fsync(stream.fileno())
                retain = True
                if received != expected:
                    raise Transient()
            except Transient:
                retain = validated
                self.backoff.defer(min(8, 2 ** min(attempt, 3)))
            finally:
                if response is not None:
                    response.close()
                if retain:
                    count = regular(path).st_size - offset
                    if count:
                        responses.append(dict(begin=start, end=end, received=count, http_status=206))
                        self.save_part(path, meta, binding, responses)
            if regular(path).st_size == end - begin + 1:
                return path
        raise Failure('range_retry_budget_exhausted')

    def completion(self, asset, identity, cache):
        rows = []
        for index, (begin, end) in enumerate(bounds_for(asset)):
            row = read_json(cache / f'part-{index}.json')
            binding = dict(schemaVersion=1, plan_sha256=self.plan_sha, asset=asset['name'], index=index,
                           begin=begin, end=end, identity=identity)
            need(set(row) == set(binding) | {'committed_bytes', 'sha256', 'responses'} and
                 all(row.get(key) == value for key, value in binding.items()) and
                 row.get('committed_bytes') == end - begin + 1 and isinstance(row.get('sha256'), str) and
                 re.fullmatch(r'[0-9a-f]{64}', row['sha256']), 'incomplete_range_provenance')
            need(digest(cache / f'part-{index}') == row['sha256'], 'range_checkpoint_digest_mismatch')
            validate_responses(row.get('responses'), begin, end, end - begin + 1)
            rows.append(dict(begin=begin, end=end, size=end - begin + 1,
                             sha256=row['sha256'], responses=row['responses']))
        return dict(schemaVersion=1, plan_sha256=self.plan_sha, asset=asset, identity=identity,
                    download_final_http_status=206, ranges=rows, network_bytes=asset['size'])

    def validate_completion(self, saved, asset, identity, payload):
        need(set(saved) == {'schemaVersion', 'plan_sha256', 'asset', 'identity', 'download_final_http_status', 'ranges', 'network_bytes'} and
             saved.get('schemaVersion') == 1 and saved.get('plan_sha256') == self.plan_sha and
             saved.get('asset') == asset and saved.get('identity') == identity and
             saved.get('download_final_http_status') == 206 and saved.get('network_bytes') == asset['size'] and
             isinstance(saved.get('ranges'), list) and len(saved['ranges']) == WORKERS,
             'complete_download_provenance_mismatch')
        for row, (begin, end) in zip(saved['ranges'], bounds_for(asset)):
            need(isinstance(row, dict) and set(row) == {'begin', 'end', 'size', 'sha256', 'responses'} and
                 row.get('begin') == begin and row.get('end') == end and row.get('size') == end - begin + 1 and
                 isinstance(row.get('sha256'), str) and re.fullmatch(r'[0-9a-f]{64}', row['sha256']),
                 'complete_download_provenance_mismatch')
            validate_responses(row.get('responses'), begin, end, end - begin + 1)
            need(digest(payload, end - begin + 1, begin) == row['sha256'], 'complete_download_provenance_mismatch')

    def cache_probe(self, asset, identity, path):
        for attempt in range(6):
            response = None
            try:
                response = self.open('GET', asset['url'], {'Range': 'bytes=0-0',
                    'If-Range': identity['etag'] or identity['last_modified']}, attempt)
                self.validate_range(response, identity, 0, 0)
                block = response.read(2)
                with path.open('rb') as stream:
                    need(block == stream.read(1) and response.read(1) == b'', 'cache_probe_mismatch')
                return
            except (Transient, OSError, EOFError, http.client.HTTPException):
                self.backoff.defer(min(8, 2 ** attempt))
            finally:
                if response is not None:
                    response.close()
        raise Failure('cache_probe_retry_budget_exhausted')

    def verify(self, asset):
        try:
            return self._verify(asset)
        except BaseException:
            self.backoff.stopped.set()
            raise

    def _verify(self, asset):
        target, cache = self.folder / asset['name'], self.cache / asset['name']
        directory(cache)
        completed = cache / 'complete.json'
        reused = os.path.lexists(target)
        if reused:
            need(regular(target).st_size == asset['size'] and digest(target) == asset['sha256'], 'existing_asset_not_complete_or_valid')
            need(completed.exists(), 'preseed_without_public_download_provenance')
        identity = self.identity(asset)
        entity = cache / 'identity.json'
        bound_identity = dict(plan_sha256=self.plan_sha, asset=asset, identity=identity)
        if entity.exists():
            need(read_json(entity) == bound_identity, 'public_asset_identity_changed')
        else:
            need(not reused, 'preseed_without_public_download_provenance')
            write_json(entity, bound_identity)
        if reused:
            receipt = read_json(completed)
            self.validate_completion(receipt, asset, identity, target)
            self.cache_probe(asset, identity, target)
        else:
            with ThreadPoolExecutor(max_workers=WORKERS) as pool:
                parts = list(pool.map(lambda item: self.part(asset, identity, cache, *item),
                    [(i, begin, end) for i, (begin, end) in enumerate(bounds_for(asset))]))
            assembled = cache / ('.assembled-' + uuid.uuid4().hex)
            try:
                with assembled.open('xb') as stream:
                    for part in parts:
                        with part.open('rb') as source:
                            while block := source.read(CHUNK):
                                stream.write(block)
                    stream.flush()
                    os.fsync(stream.fileno())
                assembled.chmod(0o600)
                need(regular(assembled).st_size == asset['size'] and digest(assembled) == asset['sha256'], 'complete_public_asset_digest_mismatch')
                receipt = self.completion(asset, identity, cache)
                self.validate_completion(receipt, asset, identity, assembled)
                if completed.exists():
                    need(read_json(completed) == receipt, 'complete_download_provenance_mismatch')
                else:
                    write_json(completed, receipt)
                os.link(assembled, target)
            finally:
                if assembled.exists():
                    assembled.unlink()
        need(regular(target).st_size == asset['size'] and digest(target) == asset['sha256'], 'complete_public_asset_digest_mismatch')
        self.progress(asset['name'] + ' download verified')
        return dict(**asset, http_status=200, availability_method='HEAD', download_final_http_status=206,
            range_proof=dict(workers=WORKERS, plan_sha256=self.plan_sha, complete_sha256_verified=True,
                reused_complete_file=reused, fresh_cache_probe=[0, 0] if reused else None,
                ranges=receipt['ranges'], final_host=identity['final_host'], http_validator=identity))


def run(root=ROOT, *, transport=None, backoff=None, progress=print):
    state, proof = read_json(root / 'release-state.json'), read_json(root / 'draft-verified.json')
    plan = release_plan(state, proof)
    verifier = Verifier(root / 'public-downloads', plan, transport=transport, backoff=backoff, progress=progress)
    with ThreadPoolExecutor(max_workers=4) as pool:
        assets = list(pool.map(verifier.verify, plan['assets']))
    result = dict(version=plan['version'], source_commit=plan['source_commit'], passed=True, assets=assets)
    path = root / 'public-downloads.json'
    write_json(path, result, replace=path.exists())
    progress('All four public assets verified')
    return result


def main(argv=None):
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    try:
        run()
    except Failure as caught:
        print('Public asset verification stopped: ' + str(caught), file=sys.stderr)
        return 1
    except Exception:
        print('Public asset verification stopped: local_or_transport_failure', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
