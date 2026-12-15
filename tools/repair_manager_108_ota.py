"""One-time legacy OTA bridge. Never modify APK, rollout receipt, tag, or PDA policy."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

REPO = "tamnv2/supra-pda-launcher"
TAG = "v0.4.7"
SOURCE = "manager-v1.0.8"
NAME = "SUPRA-PDA-Manager-v1.0.8.exe"
CHECKSUM = NAME + ".sha256"
MANIFEST = "manager-ota.json"
RECEIPT = "launcher-rollout-receipt.json"
SHA = "8831466ca3ff6f2fda58a7249c527d66780c20cb9ffdef6679dbe5d95d70e6ba"
SIZE = 18276864
RECEIPT_SHA = "82f169e2ec4da5ac5f39817e7aac2c7fe1eea5daa93c31c53234a0ce9b03a141"
SOURCE_SHA = "802fdfedcec88dc0907b51034b4f5c063ac298d2"
OLD_MANIFEST_SHA = "5a9b89820894100388bf22f2b66373b2170031717516d2db366aa73078e7c7e8"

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
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == "refs/heads/main" and os.environ.get("GITHUB_ACTOR") == "tamnv2" and os.environ.get("GITHUB_TRIGGERING_ACTOR") == "tamnv2" and os.environ.get("CONFIRM") == "DUYET OTA MANAGER 1.0.8", "Owner approval required")
    run = api("actions/runs/49531878114")
    require(run["conclusion"] == "success" and run["head_sha"] == SOURCE_SHA and run["actor"]["login"] == "tamnv2" and run["triggering_actor"]["login"] == "tamnv2" and run["event"] == "workflow_dispatch", "Original Manager release not approved")
    source = release(SOURCE)
    require(source["target_commitish"] == SOURCE_SHA, "Source release commit mismatch")
    sa = assets(source)
    verify_asset(sa, NAME, SHA, SIZE)
    verify_asset(sa, CHECKSUM, "b293f9ed2379fd9694a9f56987376b2e71234def2fe501a0a907146001f7862e")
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
        require(r["schema"] == "supra.launcher.owner_receipt.v1" and r["approved_by"] == "tamnv2" and r["version"] == "0.4.7", "Existing Launcher receipt rejected")
        exe = download(SOURCE, NAME, new)
        check = download(SOURCE, CHECKSUM, new)
        require(exe.stat().st_size == SIZE and digest(exe) == SHA and check.read_text().split() == [SHA, NAME], "Source binary verification failed")
        manifest = {"schema": "supra.manager.ota.v1", "release_tag": TAG, "version": "1.0.8", "asset": NAME, "sha256": SHA, "size": SIZE}
        prior = download(TAG, MANIFEST, old)
        prev = json.loads(prior.read_text())
        require(prev == manifest or (digest(prior) == OLD_MANIFEST_SHA and prev["version"] == "1.0.7" and prev["release_tag"] == TAG), "Unexpected previous manifest; no overwrite")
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
        verify_asset(final, NAME, SHA, SIZE)
        verify_asset(final, CHECKSUM, digest(check))
        verified = root / "verified"; verified.mkdir()
        require(json.loads(download(TAG, MANIFEST, verified).read_text()) == manifest, "Public OTA manifest mismatch")
        require(digest(download(TAG, RECEIPT, verified)) == RECEIPT_SHA, "Receipt changed")
        print("Manager 1.0.7 -> 1.0.8 legacy OTA metadata PASS; APK/receipt unchanged")

if __name__ == "__main__":
    main()
