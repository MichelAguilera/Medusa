import re
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from medusa.inventory.sizes import parse_size_mib


class ZoneInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    upstreams: list[str] = Field(default_factory=list)
    # CoreDNS forward transport for this zone's upstreams. "dot" switches to
    # DNS-over-TLS (tcp/853) and requires forwarder_tls_servername for cert
    # validation.
    forwarder_mode: Literal["udp", "dot"] = "udp"
    forwarder_tls_servername: str | None = None
    # plain UDP so pool lookups survive a bad clock (T-110)
    plaintext_domains: list[str] = Field(default_factory=list)
    tls: Literal["acme"] | None = None
    redirect_to: str | None = None

    @field_validator("name")
    @classmethod
    def normalize_zone_name(cls, value: str) -> str:
        normalized = value.strip().lower().removesuffix(".")
        if not normalized:
            raise ValueError("zone name cannot be empty")
        return normalized

    @field_validator("upstreams")
    @classmethod
    def upstreams_cannot_be_empty_strings(cls, value: list[str]) -> list[str]:
        normalized = [item.strip() for item in value]
        if any(not item for item in normalized):
            raise ValueError("upstreams cannot contain empty values")
        return normalized

    @field_validator("forwarder_tls_servername")
    @classmethod
    def normalize_tls_servername(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("forwarder_tls_servername cannot be empty when set")
        if " " in normalized:
            raise ValueError(
                "forwarder_tls_servername must be a single hostname, not a list"
            )
        return normalized

    @field_validator("redirect_to")
    @classmethod
    def normalize_redirect_to(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower().removesuffix(".")
        if not normalized:
            raise ValueError("redirect_to cannot be empty when set")
        return normalized

    @field_validator("plaintext_domains")
    @classmethod
    def normalize_plaintext_domains(cls, value: list[str]) -> list[str]:
        normalized = []
        for item in value:
            domain = item.strip().lower().removesuffix(".")
            if not domain:
                raise ValueError("plaintext_domains cannot contain empty values")
            if " " in domain:
                raise ValueError(
                    f"plaintext_domains entry {item!r} must be a single domain"
                )
            normalized.append(domain)
        if len(set(normalized)) != len(normalized):
            raise ValueError("plaintext_domains cannot contain duplicates")
        return normalized

    @model_validator(mode="after")
    def validate_forwarder_combo(self) -> Self:
        if self.forwarder_mode == "dot" and self.forwarder_tls_servername is None:
            raise ValueError(
                f"zone {self.name}: forwarder_mode 'dot' requires "
                f"forwarder_tls_servername"
            )
        if self.forwarder_mode == "udp" and self.forwarder_tls_servername is not None:
            raise ValueError(
                f"zone {self.name}: forwarder_tls_servername is only valid "
                f"with forwarder_mode 'dot'"
            )
        if self.plaintext_domains and self.forwarder_mode != "dot":
            raise ValueError(
                f"zone {self.name}: plaintext_domains is only valid with "
                f"forwarder_mode 'dot'"
            )
        if self.tls is not None and self.redirect_to is not None:
            raise ValueError(
                f"zone {self.name}: a tls zone cannot also redirect_to another"
            )
        if self.redirect_to == self.name:
            raise ValueError(f"zone {self.name}: redirect_to cannot name itself")
        return self


class NetworkConfig(BaseModel):
    """Static-networking inputs that ``ip`` alone does not carry. Used both
    as the optional global default block (``DnsInventory.network``) and as a
    per-host override (``HostInventory.network``). Every field is optional;
    a host opted into managed networking resolves each one from its override
    first, then the global default. Completeness is enforced at the
    ``DnsInventory`` level by ``resolve_host_network``, which is the single
    source of merge truth (it can see both layers).
    """

    model_config = ConfigDict(extra="forbid")

    interface: str | None = None
    prefix: int | None = Field(default=None, ge=1, le=128)
    gateway: IPv4Address | IPv6Address | None = None
    nameservers: list[IPv4Address | IPv6Address] = Field(default_factory=list)

    @field_validator("interface")
    @classmethod
    def normalize_interface(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("interface cannot be empty when set")
        return normalized


class ResolvedHostNetwork(BaseModel):
    """A host's managed-network config after merging override + global
    defaults. Only produced for hosts that opt in (``manage_network: true``)
    and only when every required field resolves."""

    model_config = ConfigDict(frozen=True)

    interface: str
    prefix: int
    gateway: str
    nameservers: tuple[str, ...]


def resolve_host_network(
    host: "HostInventory", defaults: "NetworkConfig | None"
) -> ResolvedHostNetwork | None:
    """Merge a host's per-host network override over the global defaults.

    Returns ``None`` for a host that has not opted into managed networking.
    Raises ``ValueError`` when a host opts in but the merged config is
    incomplete, or when a host supplies overrides without opting in, or when
    the gateway is not on the host's own subnet. This is called both by
    ``DnsInventory``'s validator (to surface errors at validation time) and
    by normalization (to build the model), so the merge logic lives once.
    """
    override = host.network
    if not host.manage_network:
        if override is not None:
            raise ValueError(
                f"host {host.name}: network overrides are set but "
                f"manage_network is false; set manage_network: true or drop "
                f"the network block"
            )
        return None

    interface = (override.interface if override else None) or (
        defaults.interface if defaults else None
    )
    prefix = (override.prefix if override else None) or (
        defaults.prefix if defaults else None
    )
    gateway = (override.gateway if override else None) or (
        defaults.gateway if defaults else None
    )
    nameservers = (
        (override.nameservers if override and override.nameservers else None)
        or (defaults.nameservers if defaults and defaults.nameservers else None)
        or []
    )

    missing = [
        field
        for field, value in (
            ("interface", interface),
            ("prefix", prefix),
            ("gateway", gateway),
            ("nameservers", nameservers),
        )
        if not value
    ]
    if missing:
        raise ValueError(
            f"host {host.name}: manage_network is true but {', '.join(missing)} "
            f"could not be resolved; set it per-host or in global network defaults"
        )

    # mypy/readers: missing-check above guarantees these are set.
    assert interface is not None and prefix is not None and gateway is not None

    network_cls = IPv4Network if isinstance(host.ip, IPv4Address) else IPv6Network
    subnet = network_cls(f"{host.ip}/{prefix}", strict=False)
    if gateway not in subnet:
        raise ValueError(
            f"host {host.name}: gateway {gateway} is not on the host's subnet "
            f"{subnet} (ip {host.ip}/{prefix})"
        )

    return ResolvedHostNetwork(
        interface=interface,
        prefix=prefix,
        gateway=str(gateway),
        nameservers=tuple(str(server) for server in nameservers),
    )


_PCI_ADDRESS = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$")


class TailscaleInventory(BaseModel):
    """Joins the host to the operator's tailnet. The login is a one-time
    `tailscale up` on the host; Medusa holds no tailnet credential."""

    model_config = ConfigDict(extra="forbid")

    # Networks this host routes for the tailnet (a subnet router), as CIDRs.
    advertise_routes: list[str] = Field(default_factory=list)

    @field_validator("advertise_routes")
    @classmethod
    def validate_advertise_routes(cls, value: list[str]) -> list[str]:
        routes = [str(IPv4Network(item.strip())) for item in value]
        if len(set(routes)) != len(routes):
            raise ValueError("advertise_routes cannot contain duplicates")
        return routes


class HypervisorInventory(BaseModel):
    """A host that runs VMs declared with ``vm.node`` (T-128). ``libvirt`` is
    a workstation or server driving QEMU/KVM through libvirtd; the node
    applies its own rendered definitions."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["libvirt"]
    # Host bridge the node's VMs attach to; the node's own config creates it.
    bridge: str
    # Absolute directory for disk images and the installer ISO.
    storage: str
    # Physical RAM; when set, the node's VM memory total is validated
    # against it.
    memory: str | None = None

    @field_validator("bridge")
    @classmethod
    def validate_bridge(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", value):
            raise ValueError(f"hypervisor.bridge is not an interface name: {value!r}")
        return value

    @field_validator("storage")
    @classmethod
    def validate_storage(cls, value: str) -> str:
        if not value.startswith("/") or value != value.rstrip("/") or " " in value:
            raise ValueError(
                f"hypervisor.storage must be an absolute path without a "
                f"trailing slash or spaces (got {value!r})"
            )
        return value

    @field_validator("memory")
    @classmethod
    def validate_memory(cls, value: str | None) -> str | None:
        if value is not None:
            parse_size_mib(value)
        return value


class VmInventory(BaseModel):
    """The VM shell of a host: where it runs and what it is given (T-128,
    shared with T-100)."""

    model_config = ConfigDict(extra="forbid")

    node: str
    cores: int = Field(ge=1)
    memory: str
    disk: str
    # Host PCI devices handed to the VM (``0000:01:00.0``). The VM holds them
    # while it runs; stopping it returns them to the node.
    passthrough: list[str] = Field(default_factory=list)

    @field_validator("memory", "disk")
    @classmethod
    def validate_size(cls, value: str) -> str:
        parse_size_mib(value)
        return value

    @field_validator("passthrough")
    @classmethod
    def validate_passthrough(cls, value: list[str]) -> list[str]:
        for address in value:
            if not _PCI_ADDRESS.fullmatch(address):
                raise ValueError(
                    f"vm.passthrough entries are full PCI addresses like "
                    f"0000:01:00.0 (got {address!r})"
                )
        if len(set(value)) != len(value):
            raise ValueError("vm.passthrough cannot contain duplicates")
        return value


class ColimaInventory(BaseModel):
    """The Colima VM that runs a darwin host's stacks (T-133)."""

    model_config = ConfigDict(extra="forbid")

    cpus: int = Field(default=4, ge=1)
    memory_gib: int = Field(default=6, ge=1)
    disk_gib: int = Field(default=100, ge=20)


class HostInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    ip: IPv4Address | IPv6Address
    # Temporary cutover address used in the controller's /etc/hosts bootstrap
    # block when real DNS does not yet resolve this host. When unset, the host
    # is NOT seeded into /etc/hosts. Clear with `medusa promote-host` once DNS
    # is live.
    bootstrap_ip: IPv4Address | IPv6Address | None = None
    zones: list[str] = Field(min_length=1)
    aliases: list[str] = Field(default_factory=list)
    # SSH user deploy dispatch connects as (nixos-rebuild --target-host).
    # When set, the host is "managed" and appears in deploy-facing outputs
    # (deploy plan, ssh aliases, bootstrap /etc/hosts). Unset = unmanaged:
    # the host exists (DNS, storage references) but is not medusa's to touch.
    deploy_user: str | None = None
    # Opt-in to Medusa-managed static networking (T-055). Default false:
    # hosts are NEVER touched unless opted in, keeping Proxmox bridge
    # networking and baremetal hosts off-limits by default.
    manage_network: bool = False
    # Per-host static-networking override. Fields left unset fall back to the
    # global `network:` defaults. Only meaningful when manage_network is true.
    network: NetworkConfig | None = None
    # Opt-in to a CoreDNS wildcard (`*.<name>.<zone>` -> the host's own IP)
    # so a host running its own unmanaged reverse proxy can do Host-header
    # routing. Proxy hosts get a wildcard automatically regardless.
    wildcard: bool = False
    # Deploy platform (T-073). "nixos" renders to a Nix module/flake driven by
    # nixos-rebuild (T-074/T-075). Unset = unmanaged: no deploy engine — a
    # record must claim its platform explicitly to be deployable (T-108).
    platform: Literal["nixos", "darwin"] | None = None
    # Host lifecycle state (T-091). "dormant" declares expected downtime: DNS
    # records and artifacts still render, but deploy dispatch skips the host
    # and the deploy stays green. Only meaningful on a deployable host; a
    # DNS-only host is already inert.
    state: Literal["active", "dormant"] = "active"
    # Deploy reachability override (T-129). None = derived in normalization
    # from what active hosts depend on.
    critical: bool | None = None
    # Guest type for a nixos host (T-078). "vm" gets the QEMU guest agent;
    # "lxc" gets no agent and cannot use disko (a container has no block
    # device); "physical" gets no agent but can use disko. nixos-only.
    nixos_guest: Literal["vm", "lxc", "physical"] = "vm"
    # GPU driver + container GPU runtime for this host (T-128). nixos-only;
    # an lxc guest has no kernel of its own to load the driver into.
    nixos_gpu: Literal["nvidia"] | None = None
    # Tailnet membership, optionally as a subnet router. nixos-only.
    tailscale: TailscaleInventory | None = None
    # This host runs VMs (T-128). Independent of platform: an unmanaged
    # workstation can be a node.
    hypervisor: HypervisorInventory | None = None
    # VM shell for this host; requires a NixOS vm guest (T-128).
    vm: VmInventory | None = None
    # Opt into Medusa-staged disko partitioning for the nixos-anywhere
    # bootstrap (T-078). The operator authors the disko layout -- disk layout
    # is operator territory (T-071/T-072) -- and render stages it verbatim
    # into the flake tree. Requires platform: nixos and a real disk (not lxc).
    nixos_disko: bool = False
    # Admin/deploy SSH public keys for this host's deploy user. Plain data
    # (public keys are not secret). Without at least one, `nixos-rebuild
    # --target-host` cannot authenticate. nixos-only.
    nixos_admin_keys: list[str] = Field(default_factory=list)
    # Legacy-BIOS boot (T-094): the raw disk GRUB installs to (e.g. /dev/vda)
    # on firmware with no UEFI, where systemd-boot/EFI would render an
    # unbootable system; the disko layout must then carry an EF02 BIOS-boot
    # partition instead of an ESP. Unset -> UEFI. Explicit device rather than
    # inferred from disko's EF02 auto-wiring. nixos-only; meaningless on lxc.
    nixos_boot_device: str | None = None
    # NixOS `system.stateVersion` -- the release the host was installed with.
    # Pinned at install and NEVER bumped on upgrade (it guards stateful
    # defaults), so it is host data, not derived from the nixpkgs pin.
    # nixos-only.
    nixos_state_version: str | None = None
    # IANA timezone, consumed by the NixOS render (`time.timeZone`). Not
    # cosmetic: without it /etc/localtime does not exist on NixOS, and a
    # compose service binding /etc/localtime makes docker auto-create the
    # missing source as a DIRECTORY (mount failure).
    timezone: str | None = None
    # The host's age recipient (public key, derived from its ssh host key via
    # `ssh-to-age`; not key material, so it lives in inventory). Added to the
    # creation_rule of every secret the host references so it can decrypt
    # host-side (T-080). Unset until harvested; a secret-referencing host
    # without one is surfaced as a warning.
    age_recipient: str | None = None
    # Control-plane seat (T-099). At most one host may set this. The
    # controller is compute-sterile -- it renders only its own control-plane
    # module and may not host stacks, routes, exports, native services, the
    # egress gateway, or coredns (enforced in normalize_nixos). nixos-only.
    controller: bool = False
    darwin_admin_keys: list[str] = Field(default_factory=list)
    darwin_state_version: int | None = None
    darwin_colima: ColimaInventory | None = None

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip().lower().removesuffix(".")
        if not normalized:
            raise ValueError("host name cannot be empty")
        if "." in normalized:
            raise ValueError("host name must be relative, not a FQDN")
        return normalized

    @field_validator("zones")
    @classmethod
    def normalize_zones(cls, value: list[str]) -> list[str]:
        normalized = [item.strip().lower().removesuffix(".") for item in value]
        if any(not item for item in normalized):
            raise ValueError("host zones cannot contain empty values")
        if len(set(normalized)) != len(normalized):
            raise ValueError("host zones must be unique")
        return normalized

    @field_validator("aliases")
    @classmethod
    def normalize_aliases(cls, value: list[str]) -> list[str]:
        normalized = [item.strip().lower().removesuffix(".") for item in value]
        if any(not item for item in normalized):
            raise ValueError("aliases cannot contain empty values")
        if any("." in item for item in normalized):
            raise ValueError("aliases must be relative, not FQDNs")
        if len(set(normalized)) != len(normalized):
            raise ValueError("aliases must be unique per host")
        return normalized

    @field_validator("deploy_user")
    @classmethod
    def normalize_deploy_user(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("deploy_user cannot be empty when set")
        return normalized

    @field_validator("age_recipient")
    @classmethod
    def normalize_age_recipient(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("age_recipient cannot be empty when set")
        if not normalized.startswith("age1"):
            raise ValueError("age_recipient must be an age1 public key")
        return normalized

    @model_validator(mode="after")
    def validate_deploy_user_requires_platform(self) -> Self:
        if self.deploy_user is not None and self.platform is None:
            raise ValueError(
                f"host {self.name}: deploy_user requires platform; a managed "
                f"host must claim its deploy engine"
            )
        return self

    @model_validator(mode="after")
    def validate_dormant_requires_deployable(self) -> Self:
        if self.state == "dormant" and self.platform is None:
            raise ValueError(
                f"host {self.name}: state 'dormant' has no effect on an "
                f"unmanaged host (no platform); drop the state field"
            )
        return self

    @model_validator(mode="after")
    def validate_bootstrap_ip_differs_from_ip(self) -> Self:
        if self.bootstrap_ip is not None and self.bootstrap_ip == self.ip:
            raise ValueError(
                f"host {self.name}: bootstrap_ip equals ip; drop bootstrap_ip "
                f"instead of duplicating the address"
            )
        return self

    @model_validator(mode="after")
    def validate_nixos_guest_options(self) -> Self:
        # nixos_guest / nixos_disko are nixos-only knobs; reject them on
        # unmanaged hosts so a misplaced field is a loud error, not a silent no-op.
        if self.platform != "nixos":
            if self.nixos_disko:
                raise ValueError(
                    f"host {self.name}: nixos_disko requires platform: nixos"
                )
            if self.nixos_gpu is not None:
                raise ValueError(
                    f"host {self.name}: nixos_gpu requires platform: nixos"
                )
            if self.tailscale is not None:
                raise ValueError(
                    f"host {self.name}: tailscale requires platform: nixos"
                )
            if self.nixos_guest != "vm":
                raise ValueError(
                    f"host {self.name}: nixos_guest is only meaningful for "
                    f"platform: nixos"
                )
            if self.nixos_admin_keys:
                raise ValueError(
                    f"host {self.name}: nixos_admin_keys requires platform: nixos"
                )
            if self.nixos_state_version is not None:
                raise ValueError(
                    f"host {self.name}: nixos_state_version requires platform: "
                    f"nixos"
                )
            if self.nixos_boot_device is not None:
                raise ValueError(
                    f"host {self.name}: nixos_boot_device requires platform: "
                    f"nixos"
                )
        if self.nixos_boot_device is not None:
            if self.nixos_guest == "lxc":
                raise ValueError(
                    f"host {self.name}: nixos_boot_device cannot apply to an "
                    f"lxc guest -- a container boots from the host kernel, "
                    f"no bootloader"
                )
            if not self.nixos_boot_device.startswith("/dev/"):
                raise ValueError(
                    f"host {self.name}: nixos_boot_device must be an absolute "
                    f"/dev path (got {self.nixos_boot_device!r})"
                )
        if self.vm is not None and (
            self.platform != "nixos" or self.nixos_guest != "vm"
        ):
            raise ValueError(
                f"host {self.name}: vm requires platform: nixos and "
                f"nixos_guest: vm"
            )
        if self.vm is not None and self.vm.node == self.name:
            raise ValueError(f"host {self.name}: a VM cannot be its own node")
        if self.nixos_gpu is not None and self.nixos_guest == "lxc":
            raise ValueError(
                f"host {self.name}: nixos_gpu cannot apply to an lxc guest "
                f"(the container runs on the host kernel)"
            )
        if self.nixos_disko and self.nixos_guest == "lxc":
            raise ValueError(
                f"host {self.name}: nixos_disko cannot apply to an lxc guest -- "
                f"a container has no block device to partition"
            )
        return self

    @model_validator(mode="after")
    def validate_darwin_options(self) -> Self:
        if self.platform != "darwin":
            if self.darwin_admin_keys:
                raise ValueError(
                    f"host {self.name}: darwin_admin_keys requires platform: "
                    f"darwin"
                )
            if self.darwin_state_version is not None:
                raise ValueError(
                    f"host {self.name}: darwin_state_version requires "
                    f"platform: darwin"
                )
            if self.darwin_colima is not None:
                raise ValueError(
                    f"host {self.name}: darwin_colima requires platform: darwin"
                )
            return self
        if self.deploy_user is None:
            raise ValueError(
                f"host {self.name}: platform darwin requires deploy_user -- "
                f"the account the controller logs in as"
            )
        if self.deploy_user == "root":
            raise ValueError(
                f"host {self.name}: a darwin deploy_user cannot be root -- "
                f"macOS has no root login; use the GUI account with "
                f"passwordless sudo"
            )
        if self.darwin_state_version is not None and self.darwin_state_version < 1:
            raise ValueError(
                f"host {self.name}: darwin_state_version must be a positive "
                f"integer (nix-darwin system.stateVersion)"
            )
        return self

    @model_validator(mode="after")
    def validate_critical(self) -> Self:
        if self.critical is None:
            return self
        if self.platform is None:
            raise ValueError(
                f"host {self.name}: critical has no effect on an unmanaged "
                f"host (no platform); drop the critical field"
            )
        if self.critical and self.state == "dormant":
            raise ValueError(
                f"host {self.name}: a dormant host cannot be critical -- "
                f"deploys skip it by declaration"
            )
        if not self.critical and self.controller:
            raise ValueError(
                f"host {self.name}: the controller is always critical -- "
                f"the seat runs the deploys"
            )
        return self

    @model_validator(mode="after")
    def validate_controller(self) -> Self:
        if not self.controller:
            return self
        if self.platform != "nixos":
            raise ValueError(
                f"host {self.name}: controller requires platform: nixos "
                f"(the control plane is a managed NixOS host, T-099)"
            )
        if self.deploy_user is None:
            raise ValueError(
                f"host {self.name}: controller requires deploy_user -- the "
                f"deploy user whose authorized_keys carry the workstation keys"
            )
        if self.state == "dormant":
            raise ValueError(
                f"host {self.name}: the controller cannot be dormant -- the "
                f"seat runs the deploys"
            )
        return self


class DnsInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    zones: list[ZoneInventory]
    hosts: list[HostInventory] = Field(default_factory=list)
    # Global static-networking defaults for hosts that opt into managed
    # networking; per-host `network:` blocks override individual fields
    # (T-055).
    network: NetworkConfig | None = None
    # SSH public keys baked into the generated installer ISO's live root
    # (T-089). Fleet-level and explicit (NOT derived from any host's
    # nixos_admin_keys) so key rotation stays deliberate. Empty = no installer
    # image is emitted. Public keys only.
    nixos_installer_keys: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_vm_nodes(self) -> Self:
        hosts = {host.name: host for host in self.hosts}
        allocated: dict[str, int] = {}
        for host in self.hosts:
            if host.vm is None:
                continue
            node = hosts.get(host.vm.node)
            if node is None:
                raise ValueError(
                    f"host {host.name}: vm.node references unknown host "
                    f"{host.vm.node!r}"
                )
            if node.hypervisor is None:
                raise ValueError(
                    f"host {host.name}: vm.node {node.name!r} declares no "
                    f"hypervisor"
                )
            allocated[node.name] = allocated.get(node.name, 0) + parse_size_mib(
                host.vm.memory
            )
        for name, total in allocated.items():
            declared = hosts[name].hypervisor.memory
            if declared is not None and total > parse_size_mib(declared):
                raise ValueError(
                    f"node {name}: its VMs are given {total} MiB but the node "
                    f"declares {parse_size_mib(declared)} MiB"
                )
        return self
    @model_validator(mode="after")
    def validate_zone_redirects(self) -> Self:
        zones = {zone.name: zone for zone in self.zones}
        for zone in self.zones:
            if zone.redirect_to is None:
                continue
            target = zones.get(zone.redirect_to)
            if target is None:
                raise ValueError(
                    f"zone {zone.name}: redirect_to names unknown zone "
                    f"{zone.redirect_to}"
                )
            if target.tls != "acme":
                raise ValueError(
                    f"zone {zone.name}: redirect_to target {target.name} must "
                    f"declare tls: acme"
                )
        return self

    @model_validator(mode="after")
    def validate_single_controller(self) -> Self:
        controllers = [host.name for host in self.hosts if host.controller]
        if len(controllers) > 1:
            raise ValueError(
                f"at most one host may set controller "
                f"(got: {', '.join(sorted(controllers))}); replacement is "
                f"succession -- the successor joins as an ordinary host and "
                f"flips the flag at seat handover (T-099)"
            )
        return self

    @field_validator("nixos_installer_keys")
    @classmethod
    def _validate_installer_keys(cls, value: list[str]) -> list[str]:
        normalized = [key.strip() for key in value]
        if any(not key for key in normalized):
            raise ValueError("nixos_installer_keys cannot contain empty values")
        if len(set(normalized)) != len(normalized):
            raise ValueError("nixos_installer_keys cannot contain duplicates")
        for key in normalized:
            # Same plaintext-transport guard as sftp authorized keys: catch a
            # pasted private key or multi-line blob before it lands in an
            # installer image.
            if "\n" in key or not key.startswith(("ssh-", "ecdsa-", "sk-")):
                raise ValueError(
                    f"nixos installer key {key[:32]!r}... does not look like "
                    f"an SSH public key (expected 'ssh-...', 'ecdsa-...' or "
                    f"'sk-...'). Only public keys belong in inventory."
                )
        return normalized

    @model_validator(mode="after")
    def validate_managed_network(self) -> Self:
        # Drives resolve_host_network for every host so opt-in completeness,
        # stray-override, and gateway-subnet errors surface at validation
        # time rather than at render/apply.
        for host in self.hosts:
            resolve_host_network(host, self.network)
        return self

    @model_validator(mode="after")
    def validate_references_and_uniqueness(self) -> Self:
        zone_names = [zone.name for zone in self.zones]
        if len(zone_names) != len(set(zone_names)):
            raise ValueError("zone names must be unique")

        known_zones = set(zone_names)
        seen_names: set[str] = set()

        for host in self.hosts:
            unknown = sorted(set(host.zones) - known_zones)
            if unknown:
                formatted = ", ".join(unknown)
                raise ValueError(
                    f"host {host.name} references unknown zone(s): {formatted}"
                )

            if host.name in host.aliases:
                raise ValueError(f"host {host.name} repeats its own name as an alias")

            for label in [host.name, *host.aliases]:
                for zone in host.zones:
                    fqdn = f"{label}.{zone}"
                    if fqdn in seen_names:
                        raise ValueError(f"duplicate DNS name: {fqdn}")
                    seen_names.add(fqdn)

        return self


def parse_dns_inventory(data: dict) -> DnsInventory:
    return DnsInventory.model_validate(data)
