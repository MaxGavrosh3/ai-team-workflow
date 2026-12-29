"""Installed trust roots and release verification."""
import hashlib
import json
import os
import stat
from pathlib import Path
from .core import Blocked

ETC = Path("/etc/sz-wf01")
RELEASE = Path(__file__).resolve().parents[1]


def file_sha(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def regular_stream(path):
    """Pin every directory and refuse links/special files in worker-owned output."""
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_PATH
    absolute = Path(path).absolute()
    parent = os.open("/", flags)
    try:
        for part in absolute.parts[1:-1]:
            if part == "..":
                raise Blocked("unsafe artifact path")
            nxt = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = nxt
        fd = os.open(absolute.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            os.close(fd)
            raise Blocked("unsafe artifact")
        return os.fdopen(fd,"rb")
    finally:
        os.close(parent)


def artifact_sha(path):
    with regular_stream(path) as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def trusted_file(path):
    path = Path(path)
    for entry in [path, *path.parents]:
        st = entry.lstat()
        if st.st_uid or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode):
            raise Blocked("untrusted configuration path")
    if not path.is_file():
        raise Blocked("configuration file missing")
    return path


def installed():
    config = json.loads(trusted_file(ETC / "config.json").read_bytes())
    profiles = trusted_file(ETC / "profiles.json")
    config["profiles_sha256"] = file_sha(profiles)
    config["profiles"] = json.loads(profiles.read_bytes())
    from .baseline import load_profile
    profile = load_profile(config["profiles"]["baseline_route"])
    if any(config["profiles"]["tests"][k] != profile[k] for k in ("required_tests", "command")):
        raise Blocked("test command or dependencies differ from release slice")
    config["slice"] = profile
    config["owner_pub"] = str(ETC / "owner.pub")
    return config


ANCHORS = (".git", ".agents", ".codex", ".aws")


def verify_anchors(root):
    for path in (root, *(root / name for name in ANCHORS)):
        st = path.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_gid or stat.S_IMODE(st.st_mode) != 0o555
                or not os.statvfs(path).f_flag & os.ST_RDONLY
                or (path != root and any(path.iterdir()))):
            raise Blocked("unsafe release anchors")


def verify_manifest(root=RELEASE, *, dev_checkout=False):
    root = Path(root)
    with regular_stream(root / "MANIFEST.json") as stream:
        manifest = json.load(stream)
    from .adapters import IMAGE
    if (manifest["state_schema"] != 2 or manifest["image_digest"] != IMAGE
            or manifest["profiles_sha256"] != manifest["files"]["config/profiles.json"]):
        raise Blocked("release metadata mismatch")
    from .core import safe_rel
    files = {Path(safe_rel(name)) for name in manifest["files"]}
    folders = {parent for path in files for parent in path.parents}
    reserved = set(ANCHORS)
    if manifest.get("readonly_anchors") != list(ANCHORS):
        raise Blocked("release anchor mismatch")
    if not dev_checkout:
        verify_anchors(root)
    if any(path.parts[0] in reserved for path in files):
        raise Blocked("reserved release entry")
    pending = [root]
    while pending:
        for entry in pending.pop().iterdir():
            path = entry.relative_to(root)
            if len(path.parts) == 1 and entry.name in reserved:
                continue
            mode = entry.lstat().st_mode
            if stat.S_ISDIR(mode) and path in folders:
                pending.append(entry)
            elif not stat.S_ISREG(mode) or path not in files and path != Path("MANIFEST.json"):
                raise Blocked("unlisted release entry")
    for path in files:
        if artifact_sha(root / path) != manifest["files"][str(path)]:
            raise Blocked("release file mismatch: " + str(path))
    return manifest
