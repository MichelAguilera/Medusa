from pydantic import BaseModel, ConfigDict

from medusa.model.nixos import (
    NixosSecretEnvFile,
    NixosSecretFile,
    NixosStack,
    NixosStagedSecret,
)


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


class DarwinColima(BaseModel):
    model_config = ConfigDict(frozen=True)

    cpus: int
    memory_gib: int
    disk_gib: int
    insecure_registries: tuple[str, ...] = ()


class DarwinModelEnvironment(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    python_package: str
    requirements: str
    # Keyed by the lock's hash, so a changed lock builds a fresh environment.
    path: str


class DarwinModelServer(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    cmd: str
    upstream_model: str | None = None
    params: tuple[tuple[str, str | int | float | bool], ...] = ()
    strip_params: tuple[str, ...] = ()
    check_endpoint: str
    ttl: int
    yield_colima: bool = False


class DarwinModels(BaseModel):
    model_config = ConfigDict(frozen=True)

    port: int
    allow_ips: tuple[str, ...]
    packages: tuple[str, ...] = ()
    environments: tuple[DarwinModelEnvironment, ...]
    servers: tuple[DarwinModelServer, ...]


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
    # Stacks run in Colima as the deploy user, synced under its home, which
    # Colima mounts into the VM at the same path.
    colima: DarwinColima | None = None
    models: DarwinModels | None = None
    stacks: tuple[NixosStack, ...] = ()
    staged_secrets: tuple[NixosStagedSecret, ...] = ()
    secret_env_files: tuple[NixosSecretEnvFile, ...] = ()
    secret_files: tuple[NixosSecretFile, ...] = ()

    @property
    def home(self) -> str:
        return f"/Users/{self.deploy_user}"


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
