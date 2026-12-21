import re
from ipaddress import ip_network
from pathlib import PurePosixPath
from typing import Any, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    conint,
    field_validator,
    model_validator,
)

from medusa.inventory.auth import AuthSecretsInventory

PROGRAM_NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]*")


def normalize_secret_source(value: str | None) -> str | None:
    if value is None:
        return None

    normalized = value.strip().removesuffix(".sops.yaml")
    if not normalized:
        raise ValueError("secret source cannot be empty")

    path = PurePosixPath(normalized)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("secret source must be a relative path under secrets")
    return normalized


class RouteInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str | None = None
    name: str | None = None
    port: conint(ge=1, le=65535) | None = None
    entrypoints: list[str] | None = None
    tls: bool | None = None
    middlewares: list[str] | None = None
    acme: bool | None = None
    auth: bool | Literal["one_factor", "two_factor"] | None = None
    auth_bypass: list[str] | None = None
    basic_auth: str | None = None

    @model_validator(mode="before")
    @classmethod
    def expand_shorthand(cls, data):
        if isinstance(data, str):
            return {"host": data}
        return data

    @field_validator("basic_auth")
    @classmethod
    def normalize_basic_auth(cls, value: str | None) -> str | None:
        return normalize_secret_source(value)

    @model_validator(mode="after")
    def validate_one_auth_kind(self) -> Self:
        if self.basic_auth and self.auth:
            raise ValueError("a route sets auth or basic_auth, not both")
        return self

    @field_validator("auth_bypass")
    @classmethod
    def normalize_auth_bypass(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        normalized = []
        for item in value:
            prefix = item.strip().rstrip("/")
            if not item.strip().startswith("/") or not prefix:
                raise ValueError(
                    f"auth_bypass entries must be path prefixes below /, got {item!r}"
                )
            normalized.append(prefix)
        if len(set(normalized)) != len(normalized):
            raise ValueError("auth_bypass cannot contain duplicates")
        return normalized

    @model_validator(mode="after")
    def validate_auth_bypass_needs_auth(self) -> Self:
        if self.auth_bypass and not self.auth:
            raise ValueError("auth_bypass is only valid on a route with auth")
        return self

    @field_validator("host", "name")
    @classmethod
    def normalize_name(cls, value: str | None) -> str | None:
        if value is None:
            return None

        normalized = value.strip().lower().removesuffix(".")
        if not normalized:
            raise ValueError("route name fields cannot be empty")
        return normalized

    @field_validator("entrypoints", "middlewares")
    @classmethod
    def normalize_string_lists(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        normalized = [item.strip() for item in value]
        if any(not item for item in normalized):
            raise ValueError("route lists cannot contain empty values")
        if len(set(normalized)) != len(normalized):
            raise ValueError("route lists cannot contain duplicates")
        return normalized


ACME_STAGING_CA = "https://acme-staging-v02.api.letsencrypt.org/directory"

OIDC_DEFAULT_SCOPES = ["openid", "profile", "email", "groups"]


class OidcClientInventory(BaseModel):
    """An OIDC relying party registered with the fleet auth provider. The
    redirect URIs are the service's https route plus each of
    ``redirect_paths``; ``secret`` is shared with the app through the
    operator's own settings binding."""

    model_config = ConfigDict(extra="forbid")

    secret: str
    redirect_paths: list[str]
    client_id: str | None = None
    name: str | None = None
    scopes: list[str] = Field(default_factory=lambda: list(OIDC_DEFAULT_SCOPES))
    policy: Literal["one_factor", "two_factor"] | None = None
    token_auth: Literal["client_secret_basic", "client_secret_post"] = (
        "client_secret_basic"
    )

    @field_validator("secret")
    @classmethod
    def normalize_secret(cls, value: str) -> str:
        normalized = value.strip().removesuffix(".sops.yaml")
        if not normalized:
            raise ValueError("oidc secret cannot be empty")
        return normalized

    @field_validator("redirect_paths")
    @classmethod
    def normalize_redirect_paths(cls, value: list[str]) -> list[str]:
        normalized = [item.strip() for item in value]
        if not normalized:
            raise ValueError("oidc redirect_paths cannot be empty")
        if any(not item.startswith("/") for item in normalized):
            raise ValueError("oidc redirect_paths must start with /")
        if len(set(normalized)) != len(normalized):
            raise ValueError("oidc redirect_paths cannot contain duplicates")
        return normalized

    @field_validator("client_id", "name")
    @classmethod
    def normalize_optional(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("oidc client_id and name cannot be empty when set")
        return normalized

    @field_validator("client_id")
    @classmethod
    def validate_client_id_charset(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError("oidc client_id may only contain letters, digits, - and _")
        return value

    @field_validator("scopes")
    @classmethod
    def normalize_scopes(cls, value: list[str]) -> list[str]:
        normalized = [item.strip() for item in value]
        if not normalized or any(not item for item in normalized):
            raise ValueError("oidc scopes cannot be empty")
        if "openid" not in normalized:
            raise ValueError("oidc scopes must include openid")
        return normalized


class AcmeInventory(BaseModel):
    """DNS-01 certificate resolver on a traefik proxy service. Provider and
    credential names pass through to Traefik's ACME driver verbatim."""

    model_config = ConfigDict(extra="forbid")

    email: str
    dns_provider: str
    ca: str = "production"
    resolvers: list[str] = Field(
        default_factory=lambda: ["1.1.1.1:53", "9.9.9.9:53"]
    )
    credentials: dict[str, "ServiceSettingInventory"] = Field(default_factory=dict)

    @field_validator("email", "dns_provider")
    @classmethod
    def normalize_required(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("acme email and dns_provider cannot be empty")
        return normalized

    @field_validator("ca")
    @classmethod
    def normalize_ca(cls, value: str) -> str:
        normalized = value.strip()
        if normalized in {"production", "staging"}:
            return normalized
        if not normalized.startswith("https://"):
            raise ValueError(
                "acme ca must be 'production', 'staging', or an https:// URL"
            )
        return normalized

    @field_validator("resolvers")
    @classmethod
    def normalize_resolvers(cls, value: list[str]) -> list[str]:
        normalized = [item.strip() for item in value]
        if not normalized or any(not item for item in normalized):
            raise ValueError("acme resolvers cannot be empty")
        return normalized

    @model_validator(mode="after")
    def validate_credentials(self) -> Self:
        for name, binding in self.credentials.items():
            if binding.secret is None:
                raise ValueError(f"acme credential {name} must reference a secret")
            if binding.delivery not in {None, "env"}:
                raise ValueError(f"acme credential {name} must use env delivery")
        return self

    @property
    def ca_server(self) -> str | None:
        if self.ca == "production":
            return None
        if self.ca == "staging":
            return ACME_STAGING_CA
        return self.ca


class ComposeInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stack_volumes: dict[str, Any] = Field(default_factory=dict)
    stack_networks: dict[str, Any] = Field(default_factory=dict)
    image: str | None = None
    build: Any = None
    init: bool | None = None
    stdin_open: bool | None = None
    tty: bool | None = None
    restart: str | None = None
    command: Any = None
    ports: list[str] = Field(default_factory=list)
    volumes: list[str] = Field(default_factory=list)
    environment: Any = None
    env_file: str | list[str] | None = None
    networks: list[str] = Field(default_factory=list)
    labels: list[str] = Field(default_factory=list)
    depends_on: Any = None
    healthcheck: dict[str, Any] | None = None
    secrets: list[str] = Field(default_factory=list)
    user: str | None = None
    shm_size: str | None = None
    mem_limit: str | None = None
    hostname: str | None = None
    # Owner (UID[:GID]) for this service's relative bind-mount data
    # directories. Medusa creates + chowns them before `compose up` so a
    # non-root container can write its config/data volume. None => Medusa does
    # not touch the dirs (Docker auto-creates them root). See T-065.
    data_owner: str | None = None

    @field_validator("data_owner")
    @classmethod
    def validate_data_owner(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        parts = value.split(":")
        if len(parts) not in (1, 2) or not all(p.isdigit() for p in parts):
            raise ValueError(
                "compose.data_owner must be 'UID' or 'UID:GID' (numeric), "
                f"got {value!r}"
            )
        return value

    @model_validator(mode="after")
    def reject_legacy_env_and_secrets(self) -> Self:
        if self.image is not None:
            raise ValueError("compose.image is forbidden; use service image")
        if self.environment is not None:
            raise ValueError("compose.environment is forbidden; use service settings")
        if self.env_file is not None:
            raise ValueError("compose.env_file is forbidden; use service settings")
        if self.secrets:
            raise ValueError("compose.secrets is forbidden; use service settings")
        return self

    @field_validator(
        "image",
        "restart",
        "user",
        "shm_size",
        "mem_limit",
        "hostname",
    )
    @classmethod
    def normalize_optional_strings(cls, value: str | None) -> str | None:
        if value is None:
            return None

        normalized = value.strip()
        if not normalized:
            raise ValueError("compose string fields cannot be empty")
        return normalized

    @field_validator("ports", "volumes", "networks", "labels", "secrets")
    @classmethod
    def normalize_string_lists(cls, value: list[str]) -> list[str]:
        normalized = [item.strip() for item in value]
        if any(not item for item in normalized):
            raise ValueError("compose lists cannot contain empty values")
        if len(set(normalized)) != len(normalized):
            raise ValueError("compose lists cannot contain duplicates")
        return normalized

    @field_validator("env_file")
    @classmethod
    def normalize_env_file(
        cls,
        value: str | list[str] | None,
    ) -> str | list[str] | None:
        if value is None:
            return None
        if isinstance(value, str):
            normalized = value.strip()
            if not normalized:
                raise ValueError("compose env_file cannot be empty")
            return normalized
        return cls.normalize_string_lists(value)


class ServiceSettingInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str | int | float | bool | None = None
    secret: str | None = None
    delivery: Literal["env", "file", "file_env"] | None = None
    file_env: str | None = None

    @model_validator(mode="before")
    @classmethod
    def expand_shorthand(cls, data):
        if isinstance(data, dict):
            return data
        return {"value": data}

    @field_validator("secret")
    @classmethod
    def normalize_secret_source(cls, value: str | None) -> str | None:
        return normalize_secret_source(value)

    @model_validator(mode="after")
    def validate_single_source(self) -> Self:
        if self.value is not None and self.secret is not None:
            raise ValueError("setting cannot define both value and secret")
        if self.value is None and self.secret is None:
            raise ValueError("setting must define value or secret")
        if self.secret is None and self.delivery is not None:
            raise ValueError("delivery is only valid for secret settings")
        if self.secret is None and self.file_env is not None:
            raise ValueError("file_env is only valid for secret settings")
        if self.delivery == "file_env" and self.file_env is None:
            raise ValueError("file_env delivery requires file_env")
        if self.delivery != "file_env" and self.file_env is not None:
            raise ValueError("file_env is only valid with file_env delivery")
        return self


class MonitoringTargetInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    port: conint(ge=1, le=65535)
    path: str = "/metrics"
    job: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)

    @field_validator("path")
    @classmethod
    def normalize_path(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized.startswith("/"):
            raise ValueError("monitoring path must start with /")
        return normalized

    @field_validator("job")
    @classmethod
    def normalize_job(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("monitoring job cannot be empty")
        return normalized

    @field_validator("labels")
    @classmethod
    def normalize_labels(cls, value: dict[str, str]) -> dict[str, str]:
        normalized: dict[str, str] = {}
        for key, val in value.items():
            key_n = key.strip()
            val_n = val.strip()
            if not key_n or not val_n:
                raise ValueError("monitoring labels cannot have empty keys or values")
            normalized[key_n] = val_n
        return normalized


class HomepageEntryInventory(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str | None = None
    icon: str | None = None
    href: str | None = None
    description: str | None = None
    order: int | None = None

    @field_validator("name", "icon", "href", "description")
    @classmethod
    def normalize_optional_strings(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("homepage string fields cannot be empty")
        return normalized


class ServiceMountInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mount: str
    target: str
    read_only: bool = False

    @field_validator("mount")
    @classmethod
    def normalize_mount(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("mount reference cannot be empty")
        return normalized

    @field_validator("target")
    @classmethod
    def normalize_target(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("mount target cannot be empty")
        if not normalized.startswith("/"):
            raise ValueError("mount target must be absolute")
        return normalized.rstrip("/") or "/"


class ServiceFileInventory(BaseModel):
    """A file Medusa delivers into the service's container, read-only, with
    its content held in the inventory. Never a secret: content is rendered
    in the clear (use ``settings`` with ``secret`` for those)."""

    model_config = ConfigDict(extra="forbid")

    target: str
    content: str

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        if not value.startswith("/") or value.endswith("/") or ":" in value:
            raise ValueError(
                f"files target must be an absolute file path without ':' "
                f"(got {value!r})"
            )
        return value

    @field_validator("content")
    @classmethod
    def validate_content(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("files content cannot be empty")
        return value


class ProgramInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    command: list[str] | None = None

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not PROGRAM_NAME_PATTERN.fullmatch(normalized):
            raise ValueError(
                f"program name must match {PROGRAM_NAME_PATTERN.pattern}, got {value!r}"
            )
        return normalized

    @field_validator("command")
    @classmethod
    def validate_command(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        if not value or any(not item.strip() for item in value):
            raise ValueError("program command must be a non-empty list of non-empty strings")
        return value


class ServicePresetInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    image: str | None = None
    route: RouteInventory | None = None
    compose: ComposeInventory | None = None
    settings: dict[str, ServiceSettingInventory] = Field(default_factory=dict)
    homepage: HomepageEntryInventory | None = None
    monitoring: MonitoringTargetInventory | None = None

    @field_validator("name", "image")
    @classmethod
    def normalize_optional_strings(cls, value: str | None) -> str | None:
        if value is None:
            return None

        normalized = value.strip()
        if not normalized:
            raise ValueError("preset string fields cannot be empty")
        return normalized


class ServiceInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str | None = None
    host: str
    stack: str | None = None
    proxy: Literal["traefik", "caddy", "nginx"] | None = None
    auth: Literal["authelia", "authentik", "keycloak"] | None = None
    auth_secrets: AuthSecretsInventory | None = None
    # Internet-egress policy. "direct" (default): traffic leaves via the host's
    # normal gateway. "tunnel": public egress is routed through a shared
    # WireGuard egress gateway while LAN traffic and inbound reachability stay
    # direct (split routing). None means "inherit the stack default"
    # (see StackInventory); the effective value is resolved by `resolve_egress`.
    # See T-066.
    egress: Literal["direct", "tunnel"] | None = None
    # Request the host GPU for this container; the host must set nixos_gpu
    # (T-128).
    gpu: bool = False
    compose: ComposeInventory | None = None
    use: list[str] = Field(default_factory=list)
    image: str | None = None
    route: RouteInventory | None = None
    routes: list[RouteInventory] = Field(default_factory=list)
    acme: AcmeInventory | None = None
    oidc: OidcClientInventory | None = None
    settings: dict[str, ServiceSettingInventory] = Field(default_factory=dict)
    mounts: list[ServiceMountInventory] = Field(default_factory=list)
    homepage: HomepageEntryInventory | None = None
    monitoring: MonitoringTargetInventory | None = None
    programs: list[ProgramInventory] = Field(default_factory=list)
    files: list[ServiceFileInventory] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_programs(self) -> Self:
        if self.programs and self.compose is None and self.stack is None:
            raise ValueError(f"service {self.id}: programs need a compose service")
        names = [program.name for program in self.programs]
        if len(names) != len(set(names)):
            raise ValueError(f"service {self.id} declares duplicate program names")
        return self

    @model_validator(mode="after")
    def validate_files(self) -> Self:
        if self.files and self.compose is None and self.stack is None:
            raise ValueError(f"service {self.id}: files need a compose service")
        targets = [file.target for file in self.files]
        if len(targets) != len(set(targets)):
            raise ValueError(f"service {self.id} declares duplicate file targets")
        return self

    @model_validator(mode="after")
    def validate_auth_secrets_on_auth_role(self) -> Self:
        if self.auth_secrets is not None and self.auth is None:
            raise ValueError(
                f"service {self.id}: auth_secrets is only valid on an auth service"
            )
        return self

    @model_validator(mode="after")
    def validate_acme_on_traefik(self) -> Self:
        if self.acme is not None and self.proxy != "traefik":
            raise ValueError(
                f"service {self.id}: acme is only valid on a traefik proxy service"
            )
        return self

    @model_validator(mode="after")
    def imply_compose_from_stack(self) -> Self:
        if self.stack is not None and self.compose is None:
            self.compose = ComposeInventory()
        return self

    @model_validator(mode="after")
    def validate_unique_mount_targets(self) -> Self:
        targets = [mount.target for mount in self.mounts]
        if len(targets) != len(set(targets)):
            raise ValueError(
                f"service {self.id} declares duplicate mount targets"
            )
        return self

    @model_validator(mode="after")
    def require_runtime_source_for_compose(self) -> Self:
        if (
            self.compose is not None
            and self.image is None
            and not self.use
            and self.compose.build is None
        ):
            raise ValueError(
                f"service {self.id} has compose without image, build, or use"
            )
        return self

    @field_validator("id", "name", "host")
    @classmethod
    def normalize_required_strings(cls, value: str | None) -> str | None:
        if value is None:
            return None

        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("service id, name, and host cannot be empty")
        return normalized

    @field_validator("stack")
    @classmethod
    def normalize_stack_fields(cls, value: str | None) -> str | None:
        if value is None:
            return None

        normalized = value.strip()
        if not normalized:
            raise ValueError("service stack cannot be empty")
        return normalized

    @field_validator("use")
    @classmethod
    def normalize_use(cls, value: list[str]) -> list[str]:
        normalized = [item.strip().lower() for item in value]
        if any(not item for item in normalized):
            raise ValueError("service use cannot contain empty values")
        if len(set(normalized)) != len(normalized):
            raise ValueError("service use cannot contain duplicates")
        return normalized

    @field_validator("image")
    @classmethod
    def normalize_image(cls, value: str | None) -> str | None:
        if value is None:
            return None

        normalized = value.strip()
        if not normalized:
            raise ValueError("service image cannot be empty")
        return normalized


class StackInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Stack-wide default egress policy applied to every service in the stack
    # that does not set its own `egress`. None leaves the built-in "direct"
    # default in place. See T-066.
    egress: Literal["direct", "tunnel"] | None = None


class EgressGatewayInventory(BaseModel):
    """Configuration for the shared WireGuard egress gateway that tunneled
    services route through. The gateway is an existing DNS host; its canonical
    IP is used as the split-DNS resolver for tunneled containers (so external
    lookups resolve through the tunnel, `.lan` stays local). The tunnel Docker
    network is external — created and owned by the host-routing layer, not by
    compose — so compose only references it by name. See T-066."""

    model_config = ConfigDict(extra="forbid")

    gateway: str
    network_name: str = "medusa-tunnel"
    # WireGuard interface name brought up on the gateway host.
    interface: str = "wg0"
    # SOPS-encrypted source (relative path under the inventory secrets root)
    # holding the full wg-quick(8) config for the gateway interface. The VPN
    # provider's keys/endpoint live here, never in cleartext inventory.
    wireguard_secret: str
    # Resolver for non-managed-zone lookups by tunneled clients, reachable
    # THROUGH the tunnel (e.g. the VPN provider's internal DNS). Sending
    # external queries here over WireGuard is what prevents a DNS leak.
    dns_upstream: str
    # CIDR for the external `medusa-tunnel` Docker network created on each
    # Docker host that runs a tunneled service. Tunneled containers get
    # addresses here; the host marks traffic from this subnet for policy
    # routing.
    tunnel_subnet: str
    # Subnets that stay DIRECT for tunneled containers (LAN, NFS, internal
    # services). Everything outside these is routed through the gateway. At
    # least one is required — miss one and that path breaks for tunneled
    # services. Operator-supplied; not hardcoded.
    lan_subnets: list[str] = Field(min_length=1)
    # Firewall mark + routing table used to steer tunneled traffic. Defaults
    # are fine unless they collide with existing host policy routing.
    fwmark: conint(ge=1, le=4294967295) = 1
    table: conint(ge=1, le=4294967295) = 100

    @field_validator("tunnel_subnet")
    @classmethod
    def validate_tunnel_subnet(cls, value: str) -> str:
        normalized = value.strip()
        try:
            ip_network(normalized, strict=False)
        except ValueError as error:
            raise ValueError(
                f"egress_gateway.tunnel_subnet must be a CIDR: {error}"
            ) from error
        return normalized

    @field_validator("lan_subnets")
    @classmethod
    def validate_lan_subnets(cls, value: list[str]) -> list[str]:
        normalized: list[str] = []
        for item in value:
            cidr = item.strip()
            try:
                ip_network(cidr, strict=False)
            except ValueError as error:
                raise ValueError(
                    f"egress_gateway.lan_subnets entry must be a CIDR: {error}"
                ) from error
            normalized.append(cidr)
        if len(set(normalized)) != len(normalized):
            raise ValueError("egress_gateway.lan_subnets cannot contain duplicates")
        return normalized

    @field_validator("gateway", "network_name", "interface", "dns_upstream")
    @classmethod
    def normalize_non_empty(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("egress_gateway fields cannot be empty")
        return normalized

    @field_validator("wireguard_secret")
    @classmethod
    def normalize_secret_source(cls, value: str) -> str:
        normalized = value.strip().removesuffix(".sops.yaml")
        if not normalized:
            raise ValueError("egress_gateway.wireguard_secret cannot be empty")
        path = PurePosixPath(normalized)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError(
                "egress_gateway.wireguard_secret must be a relative path "
                "under secrets"
            )
        return normalized


def resolve_egress(
    service: ServiceInventory,
    stacks: dict[str, "StackInventory"],
) -> Literal["direct", "tunnel"]:
    """Resolve a service's effective egress: per-service value wins, then the
    stack default, else the built-in "direct"."""
    if service.egress is not None:
        return service.egress
    if service.stack is not None:
        stack = stacks.get(service.stack)
        if stack is not None and stack.egress is not None:
            return stack.egress
    return "direct"


class ServicesInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    presets: dict[str, ServicePresetInventory] = Field(default_factory=dict)
    stacks: dict[str, StackInventory] = Field(default_factory=dict)
    egress_gateway: EgressGatewayInventory | None = None
    services: list[ServiceInventory] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_egress(self) -> Self:
        any_tunneled = False
        for service in self.services:
            if resolve_egress(service, self.stacks) != "tunnel":
                continue
            any_tunneled = True
            # A reverse proxy must stay directly reachable; routing its egress
            # through the tunnel would break inbound routing (T-066).
            if service.proxy is not None:
                raise ValueError(
                    f"service {service.id}: egress 'tunnel' is invalid for a "
                    f"proxy service ({service.proxy}); a reverse proxy must "
                    f"stay directly reachable"
                )
        if any_tunneled and self.egress_gateway is None:
            raise ValueError(
                "services declare egress 'tunnel' but no egress_gateway is "
                "configured; set egress_gateway (gateway host + network) so "
                "tunneled services have a route and a resolver"
            )
        return self

    @model_validator(mode="after")
    def validate_service_ids(self) -> Self:
        ids = [service.id for service in self.services]
        if len(ids) != len(set(ids)):
            raise ValueError("service ids must be unique")
        return self

    @model_validator(mode="after")
    def validate_program_names(self) -> Self:
        owners: dict[str, str] = {}
        for service in self.services:
            for program in service.programs:
                if program.name in owners:
                    raise ValueError(
                        f"program {program.name!r} is declared by both "
                        f"{owners[program.name]} and {service.id}"
                    )
                owners[program.name] = service.id
        return self

    @model_validator(mode="after")
    def validate_secret_settings(self) -> Self:
        for service in self.services:
            self._validate_secret_settings(service.id, service.settings)

        for preset_name, preset in self.presets.items():
            self._validate_secret_settings(f"preset {preset_name}", preset.settings)

        return self

    def _validate_secret_settings(
        self,
        owner: str,
        settings: dict[str, ServiceSettingInventory],
    ) -> None:
        for setting_name, binding in settings.items():
            if binding.secret is not None and binding.delivery is None:
                raise ValueError(f"{owner} setting {setting_name} requires delivery")

    @model_validator(mode="after")
    def validate_presets(self) -> Self:
        unknown_service_presets = sorted(
            preset_name
            for service in self.services
            for preset_name in service.use
            if preset_name not in self.presets
        )
        if unknown_service_presets:
            formatted = ", ".join(unknown_service_presets)
            raise ValueError(f"services reference unknown presets: {formatted}")

        return self


def parse_services_inventory(data: dict) -> ServicesInventory:
    return ServicesInventory.model_validate(data)
