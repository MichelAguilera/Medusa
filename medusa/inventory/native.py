"""Inventory schema for host-native services -- daemons with users that are
neither HTTP routes nor stack containers (T-076). Today the only type is `sftp`
(OpenSSH `Match Group sftp` chroot + per-user authorized public keys + a
storage bind). A dedicated file rather than `services.yaml`: native daemons do
not fit the compose-shaped `services` record. Type-specific, not free-form
passthrough."""

import re
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class SftpSharedInventory(BaseModel):
    """A shared space (T-084): a group-writable common area visible inside every
    member's chroot at ``shared/<name>``. This block declares ONLY the group
    concept (name, pinned gid, members); the storage itself -- the export and
    one mount per member at ``/srv/sftp/<member>/shared/<name>`` -- is authored
    in storage.yaml like every other export/mount (storage declarations never
    live anywhere else). Normalize cross-checks the two files."""

    model_config = ConfigDict(extra="forbid")

    name: str
    # Pinned numeric gid, mirroring SftpUserInventory.uid: NFS sec=sys checks
    # numeric ids, so the group's gid must agree with the server-side chgrp of
    # the export dir (2775, setgid).
    gid: int
    # Member user names (from this service's ``users``). Empty means every user.
    members: list[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _nonempty_lower(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("shared space name cannot be empty")
        return normalized

    @field_validator("name")
    @classmethod
    def _reserved_name(cls, value: str) -> str:
        if value == "sftp":
            raise ValueError(
                "shared space cannot be named 'sftp' (collides with the group "
                "that routes users into the chroot Match block)"
            )
        return value

    @field_validator("gid")
    @classmethod
    def _positive_gid(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("shared space gid must be a positive integer")
        return value

    @field_validator("members")
    @classmethod
    def _normalize_members(cls, value: list[str]) -> list[str]:
        normalized = [member.strip().lower() for member in value]
        if any(not member for member in normalized):
            raise ValueError("shared space members cannot be empty strings")
        if len(set(normalized)) != len(normalized):
            raise ValueError("shared space members cannot contain duplicates")
        return normalized


class SftpUserInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    # Authorized SSH *public* keys (>=1), verbatim. Public keys are not
    # secret, so they ride as plain inventory data instead of sops references
    # (T-078).
    authorized_keys: list[str]
    # Mount id from storage.yaml. The mount's mountpoint must sit under the
    # user's derived chroot; normalize enforces that so the writable area is
    # inside the root-owned ChrootDirectory.
    storage: str
    # Optional fixed uid (e.g. to match an NFS export's file ownership). Omit to
    # let NixOS allocate. There is no per-user gid: every sftp user shares the
    # `sftp` group so the single `Match Group sftp` chroot block applies to them.
    uid: int | None = None

    @field_validator("name", "storage")
    @classmethod
    def _nonempty_lower(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("sftp user name and storage ref cannot be empty")
        return normalized

    @field_validator("authorized_keys")
    @classmethod
    def _normalize_keys(cls, value: list[str]) -> list[str]:
        normalized = [key.strip() for key in value]
        if any(not key for key in normalized):
            raise ValueError("sftp authorized keys cannot be empty")
        if not normalized:
            raise ValueError("sftp user must declare at least one authorized key")
        if len(set(normalized)) != len(normalized):
            raise ValueError("sftp authorized keys cannot contain duplicates")
        for key in normalized:
            # Catch a pasted private key or multi-line blob before it lands
            # in a rendered module.
            if "\n" in key or not key.startswith(("ssh-", "ecdsa-", "sk-")):
                raise ValueError(
                    f"sftp authorized key {key[:32]!r}... does not look like an "
                    f"SSH public key (expected 'ssh-...', 'ecdsa-...' or "
                    f"'sk-...'). Only public keys belong in inventory."
                )
        return normalized


class SftpServiceInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["sftp"]
    host: str
    users: list[SftpUserInventory]
    shared: list[SftpSharedInventory] = Field(default_factory=list)

    @field_validator("host")
    @classmethod
    def _normalize_host(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("native service host cannot be empty")
        return normalized

    @field_validator("users")
    @classmethod
    def _validate_users(
        cls, value: list[SftpUserInventory]
    ) -> list[SftpUserInventory]:
        if not value:
            raise ValueError("sftp service must declare at least one user")
        names = [user.name for user in value]
        if len(names) != len(set(names)):
            raise ValueError("sftp user names must be unique within a service")
        return value

    @model_validator(mode="after")
    def _validate_shared(self) -> Self:
        share_names = [share.name for share in self.shared]
        if len(share_names) != len(set(share_names)):
            raise ValueError("shared space names must be unique within a service")
        gids = [share.gid for share in self.shared]
        if len(gids) != len(set(gids)):
            raise ValueError("shared space gids must be unique within a service")
        user_names = {user.name for user in self.users}
        for share in self.shared:
            if share.name in user_names:
                raise ValueError(
                    f"shared space '{share.name}' collides with an sftp user "
                    f"name; pick a distinct name (it becomes a Unix group)"
                )
            unknown = sorted(set(share.members) - user_names)
            if unknown:
                formatted = ", ".join(unknown)
                raise ValueError(
                    f"shared space '{share.name}' lists members that are not "
                    f"sftp users on this service: {formatted}"
                )
        return self


_CASK_TOKEN = re.compile(r"[a-z0-9][a-z0-9@._+-]*")


class CasksServiceInventory(BaseModel):
    """Homebrew casks on a darwin host: apps that aren't in nixpkgs (T-133)."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["casks"]
    host: str
    casks: list[str]

    @field_validator("host")
    @classmethod
    def _normalize_host(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("native service host cannot be empty")
        return normalized

    @field_validator("casks")
    @classmethod
    def _validate_casks(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("casks service must list at least one cask")
        for cask in value:
            if not _CASK_TOKEN.fullmatch(cask):
                raise ValueError(f"'{cask}' is not a Homebrew cask token")
        if len(set(value)) != len(value):
            raise ValueError("casks cannot contain duplicates")
        return value


_APP_BUNDLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+-]*\.app")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class DarwinAppInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    app: str
    url: str
    sha256: str

    @field_validator("app")
    @classmethod
    def _bundle_name(cls, value: str) -> str:
        if not _APP_BUNDLE.fullmatch(value):
            raise ValueError(f"'{value}' is not an app bundle name like 'Foo.app'")
        return value

    @field_validator("url")
    @classmethod
    def _https_dmg(cls, value: str) -> str:
        if not value.startswith("https://") or not value.endswith(".dmg"):
            raise ValueError(f"app url must be an https .dmg: {value}")
        return value

    @field_validator("sha256")
    @classmethod
    def _hex_digest(cls, value: str) -> str:
        if not _SHA256.fullmatch(value):
            raise ValueError("app sha256 must be 64 lowercase hex characters")
        return value


class AppsServiceInventory(BaseModel):
    """Signed apps from a pinned .dmg, copied into /Applications on a darwin
    host (T-133), for apps whose signature can't survive the Nix store."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["apps"]
    host: str
    apps: list[DarwinAppInventory]

    @field_validator("host")
    @classmethod
    def _normalize_host(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("native service host cannot be empty")
        return normalized

    @field_validator("apps")
    @classmethod
    def _validate_apps(
        cls, value: list[DarwinAppInventory]
    ) -> list[DarwinAppInventory]:
        if not value:
            raise ValueError("apps service must list at least one app")
        names = [app.app for app in value]
        if len(set(names)) != len(names):
            raise ValueError("apps cannot list the same bundle twice")
        return value


_NAME = re.compile(r"[a-z0-9][a-z0-9._-]*")


def _check_name(value: str, what: str) -> str:
    if not _NAME.fullmatch(value):
        raise ValueError(f"{what} '{value}' must be lowercase letters, digits, . _ -")
    return value


class ModelEnvironmentInventory(BaseModel):
    """A Python environment pinned by a hash-locked requirements file under
    inventory/darwin/models/ (``uv pip compile --generate-hashes``)."""

    model_config = ConfigDict(extra="forbid")

    name: str
    python: Literal["3.12", "3.13"] = "3.12"
    requirements: str

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return _check_name(value, "environment")

    @field_validator("requirements")
    @classmethod
    def _requirements(cls, value: str) -> str:
        if "/" in value or not value.endswith(".txt"):
            raise ValueError(
                f"requirements '{value}' must be a .txt file name in "
                f"inventory/darwin/models/"
            )
        return value


MODEL_FILE_TYPES = {".wav": "audio/wav", ".flac": "audio/flac", ".mp3": "audio/mpeg"}


class ModelInventory(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    name: str
    environment: str
    # argv; the first item is an executable in the environment's bin/.
    # llama-swap substitutes ${PORT}.
    command: list[str]
    upstream_model: str | None = None
    params: dict[str, str | int | float | bool] = Field(default_factory=dict)
    param_files: dict[str, str] = Field(default_factory=dict)
    strip_params: list[str] = Field(default_factory=list)
    check_endpoint: str = "/health"
    ttl: int = Field(default=300, ge=0)
    yield_colima: bool = Field(default=False, alias="yield")

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return _check_name(value, "model")

    @field_validator("strip_params")
    @classmethod
    def _strip_params(cls, value: list[str]) -> list[str]:
        for key in value:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) or key == "model":
                raise ValueError(f"cannot strip '{key}'")
        return value

    @field_validator("param_files")
    @classmethod
    def _param_files(cls, value: dict[str, str]) -> dict[str, str]:
        for name in value.values():
            parts = name.split("/")
            if name.startswith("/") or ".." in parts or not name.endswith(
                tuple(MODEL_FILE_TYPES)
            ):
                raise ValueError(
                    f"param file '{name}' must be a relative path ending in one of "
                    f"{', '.join(sorted(MODEL_FILE_TYPES))}"
                )
        return value

    @model_validator(mode="after")
    def _params_disjoint(self) -> Self:
        clash = (set(self.params) | set(self.strip_params)) & set(self.param_files)
        clash |= set(self.params) & set(self.strip_params)
        if clash:
            raise ValueError(
                f"model '{self.name}': {', '.join(sorted(clash))} set more than once"
            )
        return self

    @field_validator("command")
    @classmethod
    def _command(cls, value: list[str]) -> list[str]:
        if not value or "/" in value[0]:
            raise ValueError(
                "model command must start with an executable name from the "
                "environment's bin/"
            )
        return value


class ModelsServiceInventory(BaseModel):
    """On-demand model servers behind llama-swap on a darwin host (T-133),
    reachable on ``port`` from ``allow`` hosts only."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["models"]
    host: str
    port: int = Field(ge=1024, le=65535)
    allow: list[str]
    # nixpkgs attributes on the model servers' PATH (e.g. ffmpeg for mp3).
    packages: list[str] = Field(default_factory=list)
    environments: list[ModelEnvironmentInventory]
    models: list[ModelInventory]

    @field_validator("packages")
    @classmethod
    def _packages(cls, value: list[str]) -> list[str]:
        for package in value:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", package):
                raise ValueError(f"'{package}' is not a nixpkgs attribute name")
        return value

    @field_validator("host")
    @classmethod
    def _normalize_host(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("native service host cannot be empty")
        return normalized

    @field_validator("allow")
    @classmethod
    def _allow(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("models must allow at least one caller host")
        return [host.strip().lower() for host in value]

    @model_validator(mode="after")
    def _references(self) -> Self:
        envs = [env.name for env in self.environments]
        if len(set(envs)) != len(envs):
            raise ValueError("model environment names must be unique")
        names = [model.name for model in self.models]
        if not names or len(set(names)) != len(names):
            raise ValueError("models need at least one model, with unique names")
        for model in self.models:
            if model.environment not in envs:
                raise ValueError(
                    f"model '{model.name}' uses unknown environment "
                    f"'{model.environment}'"
                )
        return self


NativeServiceInventory = Annotated[
    SftpServiceInventory
    | CasksServiceInventory
    | AppsServiceInventory
    | ModelsServiceInventory,
    Field(discriminator="type"),
]


class NativeServicesInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    native_services: list[NativeServiceInventory] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_one_per_host(self) -> Self:
        # A host's sftp config is a single openssh daemon; two sftp services on
        # one host would render conflicting Match blocks.
        keys = [(service.type, service.host) for service in self.native_services]
        for service_type, host in keys:
            if keys.count((service_type, host)) > 1:
                raise ValueError(
                    f"a host may declare at most one {service_type} native "
                    f"service ({host})"
                )
        return self

    @property
    def sftp_services(self) -> list[SftpServiceInventory]:
        return [s for s in self.native_services if isinstance(s, SftpServiceInventory)]

    @property
    def casks_services(self) -> list[CasksServiceInventory]:
        return [s for s in self.native_services if isinstance(s, CasksServiceInventory)]

    @property
    def apps_services(self) -> list[AppsServiceInventory]:
        return [s for s in self.native_services if isinstance(s, AppsServiceInventory)]

    @property
    def models_services(self) -> list[ModelsServiceInventory]:
        return [
            s for s in self.native_services if isinstance(s, ModelsServiceInventory)
        ]


def parse_native_inventory(data: dict | None) -> NativeServicesInventory:
    return NativeServicesInventory.model_validate(data or {})
