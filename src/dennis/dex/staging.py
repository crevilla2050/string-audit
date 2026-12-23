"""Private disk-backed workspaces for individual Dennis operations.

A process interrupted without cleanup may leave a workspace behind. Operators
should inspect ownership and confirm the job is no longer running before
removing that specific workspace; Dennis never cleans up unfamiliar jobs.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import stat
import tempfile

from dennis.utils import get_dennis_home

MIN_FREE_BYTES = 64 * 1024 * 1024


class StagingUnavailable(RuntimeError):
    """The required private staging environment cannot be established."""


class InsufficientStagingSpace(StagingUnavailable):
    """Local staging capacity is insufficient to begin verification."""


def _filesystem_type(path):
    """Identify the Linux mount containing path without following mount aliases."""
    resolved = path.resolve()
    best = None
    try:
        lines = Path('/proc/self/mountinfo').read_text().splitlines()
    except OSError as exc:
        raise StagingUnavailable('Cannot verify staging filesystem type') from exc
    for line in lines:
        fields = line.split()
        try:
            separator = fields.index('-')
            mountpoint = Path(fields[4].replace('\\040', ' ').replace('\\011', '\t').replace('\\134', '\\'))
            if resolved == mountpoint or mountpoint in resolved.parents:
                if best is None or len(str(mountpoint)) > best[0]:
                    best = (len(str(mountpoint)), fields[separator + 1])
        except (ValueError, IndexError):
            continue
    if best is None:
        raise StagingUnavailable('Cannot identify staging filesystem')
    return best[1]


@contextmanager
def operation_staging(*, keep=False):
    home = get_dennis_home()
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    staging = home / '.staging-dir'
    staging.mkdir(mode=0o700, exist_ok=True)
    info = staging.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise StagingUnavailable('Dennis staging directory must be owned by the current user and private (0700)')
    fs_type = _filesystem_type(staging)
    if fs_type in {'tmpfs', 'ramfs', 'hugetlbfs', 'overlay'}:
        raise StagingUnavailable(f'Dennis staging storage is not verified disk-backed: {fs_type}')
    if shutil.disk_usage(staging).free < MIN_FREE_BYTES:
        raise InsufficientStagingSpace('Dennis staging requires at least 64 MiB of free disk space')
    workspace = Path(tempfile.mkdtemp(prefix='job-', dir=staging))
    try:
        yield workspace
    finally:
        if keep:
            print(f'[Dennis] Generated files retained: {workspace}')
        else:
            shutil.rmtree(workspace)
