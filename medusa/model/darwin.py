from pydantic import BaseModel, ConfigDict


class DarwinNetwork(BaseModel):
    """Static address pinned on the network service bound to ``interface``
    (a BSD device name such as ``en9``) with ``networksetup``."""

    model_config = ConfigDict(frozen=True)

    interface: str
    ip: str
    netmask: str
    gateway: str
    nameservers: tuple[str, ...]


class DarwinApp(BaseModel):
    model_config = ConfigDict(frozen=True)

    app: str
    url: str
    sha256: str


class DarwinHost(BaseModel):
    """One nix-darwin host, fully derived for ``render_darwin`` (T-133)."""

    model_config = ConfigDict(frozen=True)

    name: str
    deploy_user: str
    deploy_target: str
    critical: bool = False
    dormant: bool = False
    admin_keys: tuple[str, ...]
    state_version: int
    timezone: str | None = None
    network: DarwinNetwork | None = None
    node_exporter_port: int
    extra_source: str | None = None
    casks: tuple[str, ...] = ()
    apps: tuple[DarwinApp, ...] = ()


class DarwinModel(BaseModel):
    """Hosts on the darwin platform. Empty when none sets ``platform:
    darwin``. Separate flake and lock from NixOS, so a darwin input never
    invalidates the NixOS lock."""

    model_config = ConfigDict(frozen=True)

    nixpkgs_ref: str
    nix_darwin_ref: str
    nix_homebrew_ref: str
    hosts: tuple[DarwinHost, ...]
    flake_lock: str | None = None
