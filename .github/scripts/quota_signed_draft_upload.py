#!/usr/bin/env python3
"""Upload the four already validated 5.0.41 products to ONE EXISTING draft.

This is trusted public workflow code, never code from the transfer checkout.
There is deliberately no create, edit, delete, publish, retry, or latest operation.
Only the Python standard library is used. Errors print fixed codes, not responses,
credentials, signed storage URLs, private checkout contents, or exception text.
"""

import argparse
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile


OWNER = "itzhaolei"
REPOSITORY = "itzhaolei/quota-bubble"
SOURCE_REPOSITORY = "itzhaolei/codex-usage-widget"
REPOSITORY_ID = 1400523515
VERSION = "5.0.41"
SOURCE = "4bb80983a6b35cc790b7d888ef0943c29e363d7c"
RELEASE_ID = 501306614
CONFIGURATION = "f832eb38eef94f7a6f6183aa98403e8b168ebe7d"
WINDOWS_WORKFLOW = ".github/workflows/quota-product-windows-build.yml"
WINDOWS_WORKFLOW_SHA256 = "8322a3f6c7d6986b329b69cbf659d303a0df306e42164f26172bf939ec9b4f24"
WINDOWS_WORKFLOW_ID = 377418213
WINDOWS_JOB_ID = 161907192452
WINDOWS = {
    "id": 18073266849,
    "run_id": 52347752538,
    "run_attempt": 1,
    "name": "quota-product-windows-" + VERSION + "-" + SOURCE,
    "size": 95500403,
    "digest": "sha256:6a56c3e69e59d89bdd7656e81688497d245cf12dd7d11bef0c564edae03f416d",
    "configuration_commit": CONFIGURATION,
}
MAC_MANIFEST_SHA256 = "e5cf4ee98f7ffc06fcbf263abc8fc7dfff406055a984426aee584dd9f2d6a451"
WINDOWS_MANIFEST_SHA256 = "a7abefa9f95d8efc67d1f0a3f19c85fe8709b4c359680e3f84176faa02ed9e87"
TEAM = "JNW73X9G2T"
CERTIFICATE = "D588DDB2C90FF956D6148DDC84A7BDA426C20BE1"
HELPER_SHA256 = "2fcb49fabcdca918000d5c76899e5a0c4738601c70b272ecad2e07eb7197fb23"
MAC_NAMES = (f"QuotaBubble-{VERSION}-macOS.dmg", f"QuotaBubble-{VERSION}-macOS-Installer.zip")
WINDOWS_NAMES = (f"QuotaBubble-{VERSION}-Windows-Setup.exe", f"QuotaBubble-{VERSION}-Windows.zip")
PRODUCTS = {
    MAC_NAMES[0]: {"size": 75994764, "sha256": "4b1d1228f95b4bafb1431a56e6c0891ae130e948c0cfa8c7b7146fa2781437f4"},
    MAC_NAMES[1]: {"size": 69610483, "sha256": "8097c227aee3cf8069cd82d8154a69b4739b178cbb9736dc14bce75bd4ea6d23"},
    WINDOWS_NAMES[0]: {"size": 48308866, "sha256": "968d2cbb0d8cc944212dfd73f5a962521d048425b0e6bdb59a7ebb831ef9d637"},
    WINDOWS_NAMES[1]: {"size": 47557077, "sha256": "4e9144f9070a3454b6fbc724b45c876a9dd216c5a59e7b12f0751f99e9cbcb55"},
}
WINDOWS_STAGES = {
    "source-version", "flutter-sdk", "analysis", "tests", "native-network-environment",
    "native-session-lifecycle", "offline-layout-captures", "packaging-tools", "windows-build",
    "native-smoke", "graphical-installer", "installer-acceptance", "installed-sqlite",
    "installed-smoke-uninstall",
}
CAPTURES = {"official-dark.png", "maple-dark.png", "other-dark.png", "maple-light.png"}
APPLICATION_PATHS = {
    ".", "Contents/MacOS/quota_bubble",
    "Contents/Frameworks/App.framework/Versions/A/Resources/flutter_assets/assets/bundled/cc-switch/macos/cc-switch",
    "Contents/Frameworks/App.framework/Versions/A/App", "Contents/Frameworks/App.framework",
    "Contents/Frameworks/FlutterMacOS.framework/Versions/A/FlutterMacOS", "Contents/Frameworks/FlutterMacOS.framework",
    "Contents/Frameworks/objective_c.framework/Versions/A/objective_c", "Contents/Frameworks/objective_c.framework",
    "Contents/Frameworks/flutter_secure_storage_macos.framework/Versions/A/flutter_secure_storage_macos",
    "Contents/Frameworks/flutter_secure_storage_macos.framework",
}
INSTALLER_PREFIX = "Contents/Resources/payload/Quota Bubble.app"
INSTALLER_PATHS = {".", "Contents/MacOS/Install Quota Bubble"} | {
    INSTALLER_PREFIX + ("/" + p if p != "." else "") for p in APPLICATION_PATHS
}
ROOT = "/repos/" + REPOSITORY
MAX_JSON = 2 * 1024 * 1024
MAX_MEMBER = 128 * 1024 * 1024
MAX_EXPANDED = 256 * 1024 * 1024
CHUNK = 1024 * 1024


class Failure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Failure(code)


def positive(value):
    return type(value) is int and 0 < value <= 2**53 - 1


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def digest(value, length=64):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None


def object_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate_json_key")
            result[key] = value
        return result
    try:
        value = json.loads(data.decode("utf-8-sig"), object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(Failure("nonfinite_json")))
    except (ValueError, UnicodeError, RecursionError):
        raise Failure("invalid_json") from None
    require(isinstance(value, dict), "json_object_required")
    return value


def checked_file(path, expected=None, limit=None):
    """No symlinks/hardlinks; hold one verified descriptor until the caller exits."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    stream = os.fdopen(descriptor, "rb")
    try:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unsafe_local_file")
        if limit is not None:
            require(info.st_size <= limit, "local_file_too_large")
        if expected is not None:
            require(info.st_size == expected["size"], "local_asset_size_mismatch")
            result = hashlib.sha256()
            for block in iter(lambda: stream.read(CHUNK), b""):
                result.update(block)
            require(result.hexdigest() == expected["sha256"], "local_asset_digest_mismatch")
            stream.seek(0)
        return stream
    except BaseException:
        stream.close()
        raise


def read_local_json(path):
    with checked_file(path, limit=MAX_JSON) as stream:
        data = stream.read(MAX_JSON + 1)
    require(len(data) <= MAX_JSON, "local_json_too_large")
    return object_json(data), data


def git(path, *arguments):
    # Never run hooks, submodules, LFS, shell fragments, or checkout-provided code.
    try:
        result = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
                                 "-C", str(path), *arguments], check=True, capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        raise Failure("git_identity_unavailable") from None
    return result.stdout


def validate_request(env):
    require(env.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
            env.get("GITHUB_REPOSITORY") == REPOSITORY and
            env.get("GITHUB_REPOSITORY_OWNER") == OWNER and
            env.get("GITHUB_ACTOR") == OWNER and env.get("GITHUB_TRIGGERING_ACTOR") == OWNER and
            env.get("GITHUB_REF") == "refs/heads/main", "workflow_context_rejected")
    version = env.get("REQUESTED_VERSION", "")
    require(re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version) is not None and
            tuple(map(int, version.split("."))) == (5, 0, 41) and version == VERSION,
            "version_rejected")
    require(digest(env.get("REQUESTED_SOURCE_SHA"), 40) and env["REQUESTED_SOURCE_SHA"] == SOURCE,
            "source_rejected")
    require(digest(env.get("REQUESTED_TRANSPORT_SHA"), 40), "transport_sha_rejected")
    require(digest(env.get("REQUESTED_MANIFEST_SHA256")), "manifest_sha256_rejected")
    release = env.get("REQUESTED_RELEASE_ID", "")
    require(re.fullmatch(r"[1-9][0-9]{0,15}", release) is not None and
            int(release) == RELEASE_ID, "release_id_rejected")
    require(digest(env.get("GITHUB_SHA"), 40), "workflow_sha_rejected")
    for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        value = env.get(key, "")
        require(re.fullmatch(r"[1-9][0-9]{0,15}", value) is not None and positive(int(value)),
                "workflow_run_identity_rejected")


def assets(records, names):
    require(isinstance(records, list) and len(records) == len(names) and
            all(isinstance(item, dict) for item in records), "asset_inventory_rejected")
    require({item.get("name") for item in records} == set(names), "asset_names_rejected")
    for item in records:
        require(type(item.get("size")) is int and item.get("size") == PRODUCTS[item["name"]]["size"] and
                item.get("sha256") == PRODUCTS[item["name"]]["sha256"], "asset_pin_mismatch")


def validate_signatures(records, paths):
    require(isinstance(records, list) and len(records) == len(paths) and
            all(isinstance(item, dict) for item in records) and
            {item.get("path") for item in records} == paths, "signature_inventory_rejected")
    for item in records:
        require(item.get("certificateSha1") == CERTIFICATE and item.get("teamIdentifier") == TEAM and
                all(item.get(key) is True for key in ("entitlementsEmpty", "hardenedRuntime", "timestamp")),
                "signature_flags_rejected")


def validate_mac_manifest(value):
    require(type(value.get("schemaVersion")) is int and value["schemaVersion"] == 1 and value.get("platform") == "macOS" and
            value.get("version") == VERSION and value.get("bundleBuild") == "1" and
            all(value.get(key) == SOURCE for key in ("sourceCommit", "applicationSourceCommit", "signingToolCommit")) and
            value.get("teamIdentifier") == TEAM and value.get("certificateSha1") == CERTIFICATE and
            value.get("bundledCcSwitchSha256") == HELPER_SHA256, "mac_identity_rejected")
    require(all(value.get(key) is True for key in (
        "releaseEligible", "notarized", "allStapledTicketsValidated", "gatekeeperAssessmentsPassed",
        "hardenedRuntime", "timestamp", "payloadUnchangedExceptSignaturesAndTickets")) and
        value.get("distributionStatus") == "developer-id-notarized" and value.get("validation") == "passed" and
        value.get("signature") == "developer-id-application" and value.get("entitlements") == {} and
        value.get("architectures") in (["arm64", "x86_64"], ["x86_64", "arm64"]) and
        value.get("dmgLayout") == {"app": "Quota Bubble.app", "applicationsSymlink": "/Applications"},
        "mac_distribution_rejected")
    validate_signatures(value.get("applicationSignatures"), APPLICATION_PATHS)
    validate_signatures(value.get("compatibilityInstallerSignatures"), INSTALLER_PATHS)
    dmg = value.get("dmgSignature", {})
    require(isinstance(dmg, dict) and dmg.get("certificateSha1") == CERTIFICATE and
            dmg.get("teamIdentifier") == TEAM and dmg.get("timestamp") is True and
            dmg.get("hardenedRuntime") is False, "dmg_signature_rejected")
    notarization = value.get("notarization")
    targets = {"application": "application-notary.zip", "dmg": MAC_NAMES[0],
               "compatibility-installer": MAC_NAMES[1]}
    require(isinstance(notarization, list) and len(notarization) == 3 and
            all(isinstance(item, dict) for item in notarization) and
            {item.get("target") for item in notarization} == set(targets), "notary_inventory_rejected")
    for item in notarization:
        require(item.get("status") == "Accepted" and type(item.get("issuesCount")) is int and
                item["issuesCount"] == 0 and item.get("submittedFile") == targets[item["target"]] and
                re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", item.get("id", "")) is not None and
                digest(item.get("submittedSha256")) and digest(item.get("logSha256")), "notary_result_rejected")
    require(len({item["id"] for item in notarization}) == 3, "notary_duplicate_id")
    tickets = value.get("stapledTickets", {})
    require(isinstance(tickets, dict) and set(tickets) == {"application", "compatibilityInstaller"},
            "stapled_ticket_inventory_rejected")
    for item in tickets.values():
        require(isinstance(item, dict) and item.get("path") == "Contents/CodeResources" and
                positive(item.get("size")) and digest(item.get("sha256")), "stapled_ticket_rejected")
    require(value.get("frozenToolSha256") == {
        "scripts/finalize-macos-distribution.py": "c69f394c80f713fbd9981dddd35b75e1ce6acd4433f43613754b37b9636eeeed",
        "scripts/macos-installer-launcher.c": "32c999f60244316375ffccc57fdb3649bdf64b086cad4157eaa6628fb93b95c0"},
        "finalizer_identity_rejected")
    parent = value.get("parentCI", {})
    require(isinstance(parent, dict) and parent.get("provider") == "github-actions" and
            parent.get("repository") == REPOSITORY and parent.get("sourceRepository") == SOURCE_REPOSITORY and
            parent.get("runId") == 52346930354 and parent.get("artifactId") == 18075496308 and
            parent.get("artifactDigest") == "sha256:25a9edd6e507bf55ac75d556a7cdd13792937323185fc741a33e03d62672bca8" and
            parent.get("intermediateDebugEntitlementsRemoved") is True, "mac_parent_ci_rejected")
    assets(value.get("assets"), MAC_NAMES)


def validate_transfer(directory, env):
    require(directory.is_dir() and not directory.is_symlink(), "unsafe_transfer_directory")
    require(git(directory, "rev-parse", "HEAD").decode().strip() == env["REQUESTED_TRANSPORT_SHA"],
            "transport_commit_mismatch")
    expected = {"transfer-manifest.json", "macos-final-manifest.json"} | {"macos/" + n for n in MAC_NAMES}
    tree = git(directory, "ls-tree", "-r", "-z", "HEAD")
    actual = set()
    objects = {}
    for record in tree.rstrip(b"\0").split(b"\0"):
        try:
            header, raw_name = record.split(b"\t", 1)
            mode, kind, object_id = header.split(b" ")
            name = raw_name.decode("utf-8")
        except (ValueError, UnicodeError):
            raise Failure("invalid_transfer_tree") from None
        require(mode == b"100644" and kind == b"blob" and digest(object_id.decode(), 40) and
                name in expected and name not in actual, "unexpected_transfer_tree_entry")
        actual.add(name)
        objects[name] = object_id.decode()
    require(actual == expected, "transfer_tree_inventory_rejected")
    on_disk = set()
    for base, directories, files in os.walk(directory, followlinks=False):
        base = Path(base)
        if base == directory and ".git" in directories:
            require(not (base / ".git").is_symlink(), "unsafe_git_directory")
            directories.remove(".git")
        for name in directories:
            path = base / name
            require(not path.is_symlink() and path.relative_to(directory).as_posix() == "macos",
                    "unexpected_transfer_directory")
        for name in files:
            path = base / name
            relative = path.relative_to(directory).as_posix()
            require(relative in expected and not path.is_symlink(), "unexpected_transfer_file")
            on_disk.add(relative)
    require(on_disk == expected, "transfer_disk_inventory_rejected")
    for name, object_id in objects.items():
        # --no-filters hashes bytes without executing checkout-defined filters.
        require(git(directory, "hash-object", "--no-filters", "--", name).decode().strip() == object_id,
                "transfer_worktree_differs_from_commit")
    value, data = read_local_json(directory / "transfer-manifest.json")
    require(sha256(data) == env["REQUESTED_MANIFEST_SHA256"], "transfer_manifest_digest_mismatch")
    require(set(value) == {"schemaVersion", "purpose", "repository", "release_id", "version", "source_commit",
                           "macos_final_manifest_sha256", "windows_artifact", "assets"} and
            type(value.get("schemaVersion")) is int and value["schemaVersion"] == 1 and
            value.get("purpose") == "maple-release-draft-upload" and value.get("repository") == REPOSITORY and
            type(value.get("release_id")) is int and value["release_id"] == RELEASE_ID and
            value.get("version") == VERSION and value.get("source_commit") == SOURCE and
            value.get("windows_artifact") == WINDOWS and
            all(type(value["windows_artifact"].get(key)) is int for key in ("id", "run_id", "run_attempt", "size")) and
            value.get("macos_final_manifest_sha256") == MAC_MANIFEST_SHA256, "transfer_manifest_binding_rejected")
    assets(value.get("assets"), PRODUCTS)
    for item in value["assets"]:
        if item["name"] in MAC_NAMES:
            require(set(item) == {"name", "size", "sha256", "transport_path"} and
                    item["transport_path"] == "macos/" + item["name"], "mac_transport_path_rejected")
        else:
            require(set(item) == {"name", "size", "sha256", "archive_member"} and
                    item["archive_member"] == "dist/" + item["name"], "windows_member_path_rejected")
    mac, mac_bytes = read_local_json(directory / "macos-final-manifest.json")
    require(sha256(mac_bytes) == MAC_MANIFEST_SHA256, "mac_manifest_digest_mismatch")
    validate_mac_manifest(mac)
    for name in MAC_NAMES:
        with checked_file(directory / "macos" / name, PRODUCTS[name]):
            pass
    return value


def utc(value):
    try:
        result = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        require(result.utcoffset() == datetime.timedelta(0), "invalid_api_timestamp")
        return result
    except (ValueError, TypeError, AttributeError):
        raise Failure("invalid_api_timestamp") from None


class GitHub:
    def __init__(self, token):
        require(isinstance(token, str) and 0 < len(token) <= 4096 and
                not any(ord(c) < 33 or ord(c) > 126 for c in token), "missing_job_token")
        self.token = token

    def connect(self, host, path, method="GET", body=None, length=None, authenticated=True):
        require(host in {"api.github.com", "uploads.github.com"} if authenticated else
                re.fullmatch(r"[a-z0-9-]+\.blob\.core\.windows\.net", host or "") is not None,
                "http_host_rejected")
        require(path.startswith("/") and not path.startswith("//") and
                all(ord(c) >= 33 and ord(c) < 127 for c in path), "http_path_rejected")
        headers = {"User-Agent": "MapleAI-signed-draft-upload/1", "Accept": "application/vnd.github+json",
                   "Accept-Encoding": "identity"}
        if authenticated:
            headers.update({"Authorization": "Bearer " + self.token, "X-GitHub-Api-Version": "2022-11-28"})
        else:
            headers["Accept"] = "application/octet-stream"
        if method == "POST":
            require(host == "uploads.github.com" and authenticated and positive(length), "upload_target_rejected")
            headers.update({"Content-Type": "application/octet-stream", "Content-Length": str(length)})
        else:
            require(method == "GET" and body is None, "http_method_rejected")
        connection = http.client.HTTPSConnection(host, timeout=90)
        try:
            connection.request(method, path, body=body, headers=headers)
            return connection, connection.getresponse()
        except Exception:
            connection.close()
            raise Failure("network_request_failed") from None

    def get(self, route):
        require(route.startswith(ROOT + "/") and "#" not in route, "api_route_rejected")
        connection, response = self.connect("api.github.com", route)
        try:
            require(response.status == 200, "api_get_failed")
            data = response.read(MAX_JSON + 1)
            require(len(data) <= MAX_JSON, "api_json_too_large")
            return object_json(data)
        finally:
            connection.close()

    def artifact(self, target):
        route = ROOT + f'/actions/artifacts/{WINDOWS["id"]}/zip'
        connection, response = self.connect("api.github.com", route)
        try:
            require(response.status == 302, "artifact_redirect_required")
            location = response.getheader("Location", "")
            require(isinstance(location, str) and len(location) <= 16384 and
                    all(33 <= ord(c) < 127 for c in location), "artifact_redirect_rejected")
            try:
                url = urllib.parse.urlsplit(location)
                valid = (url.scheme == "https" and url.username is None and url.password is None and
                         url.port in (None, 443) and not url.fragment and
                         re.fullmatch(r"[a-z0-9-]+\.blob\.core\.windows\.net", url.hostname or "") is not None)
            except ValueError:
                valid = False
            require(valid, "artifact_redirect_rejected")
            host, path = url.hostname, url.path + ("?" + url.query if url.query else "")
        finally:
            connection.close()
        # Deliberately create a separate unauthenticated request. No automatic
        # redirect handler exists and the GitHub token never leaves GitHub.
        connection, response = self.connect(host, path, authenticated=False)
        try:
            require(response.status == 200 and response.getheader("Content-Encoding", "identity") == "identity",
                    "artifact_download_failed")
            length = response.getheader("Content-Length")
            require(length is None or length == str(WINDOWS["size"]), "artifact_content_length_mismatch")
            result, size = hashlib.sha256(), 0
            with target.open("xb") as output:
                while True:
                    block = response.read(CHUNK)
                    if not block:
                        break
                    size += len(block)
                    require(size <= WINDOWS["size"], "artifact_download_too_large")
                    output.write(block)
                    result.update(block)
            require(size == WINDOWS["size"] and "sha256:" + result.hexdigest() == WINDOWS["digest"],
                    "artifact_archive_digest_mismatch")
        finally:
            connection.close()

    def upload(self, name, path):
        require(name in PRODUCTS, "upload_name_rejected")
        route = ROOT + f"/releases/{RELEASE_ID}/assets?name=" + urllib.parse.quote(name, safe="")
        with checked_file(path, PRODUCTS[name]) as body:
            connection, response = self.connect("uploads.github.com", route, "POST", body,
                                                 PRODUCTS[name]["size"])
            try:
                # Any conflict or ambiguous interrupted upload stops this run.
                # A later explicit dispatch may only skip a complete exact match.
                require(response.status == 201, "asset_upload_failed_no_retry")
                data = response.read(MAX_JSON + 1)
                require(len(data) <= MAX_JSON, "upload_response_too_large")
                return object_json(data)
            finally:
                connection.close()


def validate_windows_api(api):
    run_id, attempt = WINDOWS["run_id"], WINDOWS["run_attempt"]
    title = f"MapleAI Windows v{VERSION} source {SOURCE} preview=false trial=false"
    run = api.get(ROOT + f"/actions/runs/{run_id}/attempts/{attempt}")
    latest = api.get(ROOT + f"/actions/runs/{run_id}")
    for item in (run, latest):
        require(item.get("id") == run_id and item.get("run_attempt") == attempt and
                item.get("status") == "completed" and item.get("conclusion") == "success" and
                item.get("event") == "workflow_dispatch" and item.get("head_branch") == "main" and
                item.get("head_sha") == CONFIGURATION and item.get("path") == WINDOWS_WORKFLOW and
                item.get("display_title") == title and item.get("actor", {}).get("login") == OWNER and
                item.get("triggering_actor", {}).get("login") == OWNER and
                item.get("workflow_id") == WINDOWS_WORKFLOW_ID and
                item.get("repository", {}).get("full_name") == REPOSITORY and
                item.get("repository", {}).get("id") == REPOSITORY_ID, "windows_run_binding_rejected")
    workflow = api.get(ROOT + f"/actions/workflows/{WINDOWS_WORKFLOW_ID}")
    require(workflow.get("id") == WINDOWS_WORKFLOW_ID and workflow.get("path") == WINDOWS_WORKFLOW and
            workflow.get("state") == "active", "windows_workflow_rejected")
    config = api.get(ROOT + "/contents/" + WINDOWS_WORKFLOW + "?ref=" + CONFIGURATION)
    import base64
    try:
        config_bytes = base64.b64decode(config.get("content", ""), validate=False)
    except (ValueError, TypeError):
        raise Failure("windows_configuration_rejected") from None
    require(config.get("type") == "file" and config.get("path") == WINDOWS_WORKFLOW and
            config.get("encoding") == "base64" and sha256(config_bytes) == WINDOWS_WORKFLOW_SHA256,
            "windows_configuration_rejected")
    jobs = api.get(ROOT + f"/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page=1")
    require(jobs.get("total_count") == 1 and isinstance(jobs.get("jobs"), list) and len(jobs["jobs"]) == 1,
            "windows_job_inventory_rejected")
    job = jobs["jobs"][0]
    require(isinstance(job, dict) and job.get("id") == WINDOWS_JOB_ID and job.get("run_id") == run_id and
            job.get("run_attempt") == attempt and job.get("name") == "Build and validate the Windows product" and
            job.get("status") == "completed" and job.get("conclusion") == "success" and
            job.get("labels") == ["windows-2022"], "windows_job_rejected")
    steps = job.get("steps")
    require(isinstance(steps, list) and 1 <= len(steps) <= 30 and
            all(isinstance(s, dict) and s.get("status") == "completed" and
                s.get("conclusion") in {"success", "skipped"} for s in steps), "windows_job_steps_rejected")
    for name in ("Validate maintenance request", "Check out the reviewed private product source",
                 "Verify source commit and product version", "Build and validate without exposing private logs",
                 "Upload only validated public product files"):
        matching = [step for step in steps if step.get("name") == name]
        require(len(matching) == 1 and matching[0].get("conclusion") == "success", "windows_required_step_rejected")
    inventory = api.get(ROOT + f"/actions/runs/{run_id}/artifacts?per_page=100&page=1")
    rows = inventory.get("artifacts")
    diagnostic = f"quota-product-windows-private-diagnostics-{run_id}-{attempt}"
    require(isinstance(rows, list) and len(rows) in (1, 2) and inventory.get("total_count") == len(rows) and
            all(isinstance(item, dict) for item in rows) and
            len({item.get("id") for item in rows}) == len(rows) and
            len({item.get("name") for item in rows}) == len(rows) and
            {item.get("name") for item in rows} <= {WINDOWS["name"], diagnostic}, "windows_artifact_inventory_rejected")
    matches = [row for row in rows if row.get("name") == WINDOWS["name"]]
    require(len(matches) == 1, "windows_product_artifact_missing")
    artifact = api.get(ROOT + f'/actions/artifacts/{WINDOWS["id"]}')
    require(artifact == matches[0], "windows_artifact_metadata_changed")
    origin = artifact.get("workflow_run", {})
    require(artifact.get("id") == WINDOWS["id"] and artifact.get("name") == WINDOWS["name"] and
            artifact.get("size_in_bytes") == WINDOWS["size"] and artifact.get("digest") == WINDOWS["digest"] and
            artifact.get("expired") is False and origin.get("id") == run_id and
            origin.get("head_sha") == CONFIGURATION and origin.get("head_branch") == "main" and
            origin.get("repository_id") == REPOSITORY_ID and origin.get("head_repository_id") == REPOSITORY_ID and
            utc(run.get("run_started_at")) <= utc(job.get("started_at")) <= utc(artifact.get("created_at")) <=
            utc(job.get("completed_at")) <= utc(run.get("updated_at")), "windows_artifact_origin_rejected")


def validate_windows_archive(path, output):
    expected = {"dist/" + name for name in WINDOWS_NAMES} | {
        "acceptance-results/windows-ci/" + name for name in CAPTURES | {"manifest.json"}}
    # Recheck the complete archive even if an injected transport claims success.
    with checked_file(path, {"size": WINDOWS["size"], "sha256": WINDOWS["digest"][7:]}):
        pass
    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            names = [entry.filename for entry in entries]
            require(len(names) == len(set(names)) == len({name.casefold() for name in names}) == 7 and
                    set(names) == expected, "windows_zip_inventory_rejected")
            total = 0
            for entry in entries:
                member = PurePosixPath(entry.filename)
                require(not member.is_absolute() and ".." not in member.parts and
                        not any(c in entry.filename for c in ("\\", ":", "\0")) and not entry.is_dir() and
                        stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG) and
                        not entry.flag_bits & 1 and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and
                        0 <= entry.file_size <= MAX_MEMBER, "unsafe_windows_zip_member")
                total += entry.file_size
            require(total <= MAX_EXPANDED, "windows_zip_expanded_too_large")
            manifest_path = "acceptance-results/windows-ci/manifest.json"
            require(archive.getinfo(manifest_path).file_size <= MAX_JSON, "windows_manifest_too_large")
            raw = archive.read(manifest_path)
            require(sha256(raw) == WINDOWS_MANIFEST_SHA256, "windows_manifest_digest_mismatch")
            value = object_json(raw)
            require(value.get("version") == VERSION and value.get("sourceSha") == SOURCE and
                    value.get("platform") == "windows-x64" and value.get("flutterVersion") == "3.47.2" and
                    value.get("validationScope") == "full-release" and value.get("validation") == "passed" and
                    isinstance(value.get("stages"), dict) and set(value["stages"]) == WINDOWS_STAGES and
                    set(value["stages"].values()) == {"passed"}, "windows_full_release_rejected")
            assets(value.get("assets"), WINDOWS_NAMES)
            # Verify the four captures in memory, but never copy/upload them.
            for name in CAPTURES:
                require(archive.read("acceptance-results/windows-ci/" + name).startswith(b"\x89PNG\r\n\x1a\n"),
                        "windows_capture_rejected")
            for name in WINDOWS_NAMES:
                with archive.open("dist/" + name) as source, (output / name).open("xb") as target:
                    while True:
                        block = source.read(CHUNK)
                        if not block:
                            break
                        target.write(block)
                with checked_file(output / name, PRODUCTS[name]):
                    pass
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError):
        raise Failure("invalid_windows_archive") from None


def validate_remote_asset(value, name):
    require(isinstance(value, dict) and value.get("name") == name and positive(value.get("id")) and
            value.get("state") == "uploaded" and type(value.get("size")) is int and
            value["size"] == PRODUCTS[name]["size"] and value.get("digest") == "sha256:" + PRODUCTS[name]["sha256"],
            "draft_asset_conflict")


def draft_inventory(api, complete=False):
    value = api.get(ROOT + f"/releases/{RELEASE_ID}")
    require(type(value.get("id")) is int and value["id"] == RELEASE_ID and value.get("draft") is True and
            value.get("prerelease") is False and value.get("tag_name") == "v" + VERSION and
            value.get("author", {}).get("login") == OWNER and
            value.get("target_commitish") == CONFIGURATION, "release_is_not_expected_owner_draft")
    rows = value.get("assets")
    require(isinstance(rows, list) and len(rows) <= 4 and all(isinstance(item, dict) for item in rows),
            "draft_asset_inventory_rejected")
    names = [item.get("name") for item in rows]
    require(all(isinstance(name, str) for name in names) and len(set(names)) == len(names) and
            set(names) <= set(PRODUCTS) and len({item.get("id") for item in rows}) == len(rows),
            "draft_asset_inventory_rejected")
    if complete:
        require(set(names) == set(PRODUCTS), "draft_incomplete")
    for row in rows:
        validate_remote_asset(row, row["name"])
    return {item["name"]: item for item in rows}


def upload_products(api, paths):
    initial = draft_inventory(api)
    uploaded, skipped = [], []
    for name in PRODUCTS:
        current = draft_inventory(api)
        # Reject deletion/replacement of any earlier observed asset.
        for old_name, old in initial.items():
            require(old_name in current and current[old_name]["id"] == old["id"], "draft_changed_during_upload")
        if name in current:
            skipped.append(name)
        else:
            returned = api.upload(name, paths[name])
            validate_remote_asset(returned, name)
            require(returned["id"] not in {item["id"] for item in current.values()}, "duplicate_uploaded_asset_id")
            uploaded.append(name)
            current[name] = returned
        initial = current
    final = draft_inventory(api, complete=True)
    require(all(final[name]["id"] == previous["id"] for name, previous in initial.items()),
            "draft_changed_after_upload")
    return final, uploaded, skipped


def run(transfer, receipt, env, api):
    validate_request(env)
    require(git(Path(__file__).resolve().parents[2], "rev-parse", "HEAD").decode().strip() == env["GITHUB_SHA"],
            "public_control_commit_mismatch")
    validate_transfer(transfer, env)
    # Fail a conflicting release before downloading anything else or writing.
    draft_inventory(api)
    validate_windows_api(api)
    temporary_root = Path(env["RUNNER_TEMP"])
    require(temporary_root.is_dir() and not temporary_root.is_symlink(), "unsafe_runner_temp")
    with tempfile.TemporaryDirectory(prefix="maple-draft-products-", dir=temporary_root) as temporary:
        work = Path(temporary)
        archive = work / "windows-product.zip"
        api.artifact(archive)
        validate_windows_archive(archive, work)
        paths = {name: transfer / "macos" / name for name in MAC_NAMES}
        paths.update({name: work / name for name in WINDOWS_NAMES})
        final, uploaded, skipped = upload_products(api, paths)
    result = {
        "schemaVersion": 1, "scope": "draft-upload-only", "releaseEligible": False,
        "draft": True, "published": False, "repository": REPOSITORY, "release_id": RELEASE_ID,
        "version": VERSION, "sourceCommit": SOURCE, "transportCommit": env["REQUESTED_TRANSPORT_SHA"],
        "transportManifestSha256": env["REQUESTED_MANIFEST_SHA256"],
        "workflowCommit": env["GITHUB_SHA"], "runId": int(env["GITHUB_RUN_ID"]),
        "runAttempt": int(env["GITHUB_RUN_ATTEMPT"]), "uploadedCount": len(uploaded), "skippedCount": len(skipped),
        "assets": [{"name": name, "id": final[name]["id"], "state": "uploaded", **PRODUCTS[name]} for name in PRODUCTS],
    }
    require(receipt.parent.parent == temporary_root and not receipt.parent.exists(), "unsafe_receipt_path")
    receipt.parent.mkdir(mode=0o700)
    with receipt.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps({"scope": result["scope"], "releaseEligible": False, "assetCount": 4,
                      "uploadedCount": len(uploaded), "skippedCount": len(skipped)}))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transfer", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        run(arguments.transfer.absolute(), arguments.receipt.absolute(), os.environ, GitHub(os.environ.get("GH_TOKEN")))
    except Failure as error:
        print("Signed draft upload stopped: " + str(error), file=sys.stderr)
        return 1
    except Exception:
        print("Signed draft upload stopped: unexpected_local_or_network_failure", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
