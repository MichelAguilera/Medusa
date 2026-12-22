"""Normalized host-native services (T-076): a platform-neutral, fully-derived
form of the "daemon with users" concept. Authorized keys are SSH *public* keys
carried verbatim as plain inventory data (T-078) -- public keys are not
secret."""

from pydantic import BaseModel, ConfigDict


class NativeSftpUser(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    # Root-owned ChrootDirectory, derived as "/srv/sftp/<name>". OpenSSH requires
    # the chroot dir to be root-owned and not group/world-writable; the writable
    # area is the storage bind beneath it (``home``).
    chroot: str
    # The user's writable home = the resolved storage mountpoint, which sits
    # under ``chroot`` (enforced in normalize). The NFS bind is the writable part.
    home: str
    uid: int | None
    # Authorized SSH public keys, verbatim from inventory. The renderer emits
    # them as `openssh.authorizedKeys.keys`; no sops-nix delivery is involved.
    authorized_keys: tuple[str, ...]


class NativeSftpShare(BaseModel):
    """A shared space (T-084): a named group-writable area visible inside every
    member's chroot at ``shared/<name>``. The actual per-member NFS mounts ride
    the storage model (synthesized from the share declaration); this carries
    what the renderer additionally needs -- the group (name + pinned gid) and
    who belongs to it."""

    model_config = ConfigDict(frozen=True)

    name: str
    # Pinned numeric gid: NFS sec=sys checks numeric ids, so this must agree
    # with the server-side chgrp of the export dir (mirrors NativeSftpUser.uid).
    gid: int
    members: tuple[str, ...]


class NativeSftpService(BaseModel):
    model_config = ConfigDict(frozen=True)

    host: str
    users: tuple[NativeSftpUser, ...]
    shares: tuple[NativeSftpShare, ...] = ()


class NativeCasks(BaseModel):
    """Homebrew casks installed on one darwin host (T-133)."""

    model_config = ConfigDict(frozen=True)

    host: str
    casks: tuple[str, ...]


class NativeApp(BaseModel):
    model_config = ConfigDict(frozen=True)

    app: str
    url: str
    sha256: str


class NativeApps(BaseModel):
    """Apps copied from pinned .dmg files into /Applications (T-133)."""

    model_config = ConfigDict(frozen=True)

    host: str
    apps: tuple[NativeApp, ...]


class NativeModelEnvironment(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    python: str
    requirements: str


class NativeModelServer(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    environment: str
    command: tuple[str, ...]
    upstream_model: str | None
    params: tuple[tuple[str, str | int | float | bool], ...]
    param_files: tuple[tuple[str, str], ...] = ()
    strip_params: tuple[str, ...] = ()
    check_endpoint: str
    ttl: int
    yield_colima: bool


class NativeModels(BaseModel):
    """llama-swap and its model servers on one darwin host (T-133)."""

    model_config = ConfigDict(frozen=True)

    host: str
    port: int
    allow_ips: tuple[str, ...]
    packages: tuple[str, ...] = ()
    environments: tuple[NativeModelEnvironment, ...]
    servers: tuple[NativeModelServer, ...]


class NativeModel(BaseModel):
    """Host-native daemons with users (T-076). Empty when no native service is
    declared. A native service on an unmanaged host is rejected in
    ``normalize_native``."""

    model_config = ConfigDict(frozen=True)

    sftp: tuple[NativeSftpService, ...]
    casks: tuple[NativeCasks, ...] = ()
    apps: tuple[NativeApps, ...] = ()
    models: tuple[NativeModels, ...] = ()
