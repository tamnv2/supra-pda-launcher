"""Manager 1.0.15 legacy OTA bridge. Never modify APK, rollout receipt, tag, or PDA policy."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

REPO = "tamnv2/supra-pda-launcher"
TAG = "v0.4.10"
SOURCE = "manager-v1.0.15"
NAME = "SUPRA-PDA-Manager-v1.0.15.exe"
CHECKSUM = NAME + ".sha256"
MANIFEST = "manager-ota.json"
RECEIPT = "launcher-rollout-receipt.json"
RECEIPT_SHA = "45e065168ef49aeb183ddf8db3a5e7bfac91572f6763b5af0744f3f250c4517b"
OLD_MANIFEST_SHA = "ed2a3eadf38c8cf8b788b36be1dc567c664cc4c9a97cbd9a28aec47fa67aa70e"

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)

def api(path):
    return json.loads(gh("api", "repos/" + REPO + "/" + path))

def release(tag):
    r = api("releases/tags/" + tag)
    require(r["tag_name"] == tag and not r["draft"] and not r["prerelease"], "Not official release")
    return r

def assets(r):
    a = {x["name"]: x for x in r["assets"]}
    require(len(a) == len(r["assets"]), "Duplicate assets")
    return a

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def download(tag, name, directory):
    gh("release", "download", tag, "--repo", REPO, "--pattern", name, "--dir", str(directory))
    return directory / name

def verify_asset(a, name, sha, size=None):
    require(name in a and a[name]["state"] == "uploaded" and a[name]["digest"] == "sha256:" + sha, "Asset mismatch: " + name)
    if size is not None:
        require(a[name]["size"] == size, "Asset size mismatch")

def immutable_assets(a):
    return {k: (v["id"], v["digest"], v["size"]) for k, v in a.items() if k not in (MANIFEST, NAME, CHECKSUM)}

def main():
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == "refs/heads/main" and os.environ.get("GITHUB_ACTOR") == "tamnv2" and os.environ.get("GITHUB_TRIGGERING_ACTOR") == "tamnv2" and os.environ.get("CONFIRM") == "DUYET OTA MANAGER 1.0.15", "Owner approval required")
    run_id = os.environ.get("SOURCE_RUN", "")
    require(run_id.isascii() and run_id.isdigit(), "Invalid source release run ID")
    run = api("actions/runs/" + run_id)
    require(run["conclusion"] == "success" and run["path"].split("@")[0] == ".github/workflows/release-manager.yml" and run["head_branch"] == "main" and run["actor"]["login"] == "tamnv2" and run["triggering_actor"]["login"] == "tamnv2" and run["event"] == "workflow_dispatch", "Original Manager release not approved")
    source = release(SOURCE)
    require(source["target_commitish"] == run["head_sha"], "Source release commit mismatch")
    require(api("git/ref/tags/" + SOURCE)["object"]["sha"] == run["head_sha"], "Source tag mismatch")
    sa = assets(source)
    require(NAME in sa and CHECKSUM in sa, "Source assets missing")
    sha = sa[NAME].get("digest", "").removeprefix("sha256:")
    size = sa[NAME]["size"]
    check_sha = sa[CHECKSUM].get("digest", "").removeprefix("sha256:")
    require(all(len(h) == 64 and all(c in "0123456789abcdef" for c in h) for h in (sha, check_sha)) and 0 < size <= 256 * 1024 * 1024, "Invalid source metadata")
    verify_asset(sa, NAME, sha, size)
    verify_asset(sa, CHECKSUM, check_sha)
    original = release(TAG)
    a = assets(original)
    verify_asset(a, RECEIPT, RECEIPT_SHA)
    protected = immutable_assets(a)
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        old = root / "old"; old.mkdir()
        new = root / "new"; new.mkdir()
        receipt = download(TAG, RECEIPT, old)
        require(digest(receipt) == RECEIPT_SHA, "Receipt hash mismatch")
        r = json.loads(receipt.read_text())
        require(r["schema"] == "supra.launcher.owner_receipt.v1" and r["approved_by"] == "tamnv2" and r["version"] == "0.4.10" and r["required"] is False and r["scope"] == "ALL", "Existing Launcher receipt rejected")
        exe = download(SOURCE, NAME, new)
        check = download(SOURCE, CHECKSUM, new)
        require(exe.stat().st_size == size and digest(exe) == sha and digest(check) == check_sha and check.read_text().split() == [sha, NAME], "Source binary verification failed")
        manifest = {"schema": "supra.manager.ota.v1", "release_tag": TAG, "version": "1.0.15", "asset": NAME, "sha256": sha, "size": size}
        prior = download(TAG, MANIFEST, old)
        prev = json.loads(prior.read_text())
        require(prev == manifest or (digest(prior) == OLD_MANIFEST_SHA and prev["version"] == "1.0.14" and prev["release_tag"] == TAG), "Unexpected previous manifest; no overwrite")
        for file in (exe, check):
            current = assets(release(TAG))
            if file.name in current:
                verify_asset(current, file.name, digest(file), file.stat().st_size)
            else:
                gh("release", "upload", TAG, str(file), "--repo", REPO)
                verify_asset(assets(release(TAG)), file.name, digest(file), file.stat().st_size)
        if prev != manifest:
            path = new / MANIFEST
            path.write_text(json.dumps(manifest, indent=2) + "\n")
            require(assets(release(TAG))[MANIFEST]["digest"] == "sha256:" + OLD_MANIFEST_SHA, "Manifest changed concurrently")
            try:
                gh("release", "upload", TAG, str(path), "--repo", REPO, "--clobber")
                verify_asset(assets(release(TAG)), MANIFEST, digest(path))
            except Exception:
                gh("release", "upload", TAG, str(prior), "--repo", REPO, "--clobber")
                raise
        final = assets(release(TAG))
        require(immutable_assets(final) == protected, "Protected release assets changed")
        verify_asset(final, NAME, sha, size)
        verify_asset(final, CHECKSUM, digest(check))
        verified = root / "verified"; verified.mkdir()
        require(json.loads(download(TAG, MANIFEST, verified).read_text()) == manifest, "Public OTA manifest mismatch")
        require(digest(download(TAG, RECEIPT, verified)) == RECEIPT_SHA, "Receipt changed")
        print("Manager 1.0.14 -> 1.0.15 legacy OTA metadata PASS; APK/receipt unchanged")

if __name__ == "__main__":
    main()
