import base64
import hashlib
import json
import pathlib
import re
import shlex
from typing import Literal, NamedTuple

from medusa.inventory.auth import AuthInventory, AuthSecretsInventory
from medusa.inventory.dns import (
    DnsInventory,
    HostInventory,
    NetworkConfig,
    parse_size_mib,
    resolve_host_network,
)
from medusa.inventory.homepage import HomepageInventory
from medusa.inventory.native import MODEL_FILE_TYPES, NativeServicesInventory
from medusa.inventory.secrets import SecretsInventory
from medusa.inventory.services import (
    ServiceSettingInventory,
    ServicesInventory,
    resolve_egress,
)
from medusa.inventory.storage import StorageInventory
from medusa.model.auth import AuthModel, AuthRule, OidcClient
from medusa.model.compose import (
    normalize_compose_data_dirs,
    normalize_compose_files,
    normalize_compose_services,
    validate_service_mount_refs,
)
from medusa.model.coredns import CorednsModel
from medusa.model.darwin import (
    DarwinApp,
    DarwinColima,
    DarwinHost,
    DarwinModel,
    DarwinModelEnvironment,
    DarwinModels,
    DarwinModelServer,
    DarwinNetwork,
)
from medusa.model.dns import DnsModel, DnsZone, HostNetwork, HostRecord
from medusa.model.homepage import HomepageCard, HomepageGroup, HomepageModel
from medusa.model.libvirt import LibvirtDomain, LibvirtModel, PciDevice
from medusa.model.hosts import BootstrapHost, ManagedHost, ManagedHostsModel
from medusa.model.monitoring import (
    NODE_EXPORTER_PORT,
    MonitoringJob,
    MonitoringModel,
    MonitoringTarget,
)
from medusa.model.native import (
    NativeApp,
    NativeApps,
    NativeCasks,
    NativeModelEnvironment,
    NativeModels,
    NativeModelServer,
    NativeModel,
    NativeSftpService,
    NativeSftpShare,
    NativeSftpUser,
)
from medusa.model.nixos import (
    NixosController,
    NixosHost,
    NixosModel,
    NixosMount,
    NixosNetwork,
    NixosNfsServer,
    NixosSshAlias,
    NixosSecretEnvFile,
    NixosSecretFile,
    NixosEgressGateway,
    NixosSecretSetting,
    NixosStack,
    NixosStagedConfig,
    NixosStagedSecret,
    NixosTunnelClient,
)
from medusa.model.services import (
    EgressGateway,
    ServiceProgram,
    ServiceRecord,
    ServicesModel,
    TraefikRoute,
)
from medusa.model.settings import generated_env_files, secret_sources
from medusa.model.sops import SopsConfigModel, SopsRule
from medusa.model.storage import (
    ExportDirectory,
    NfsExport,
    NfsExportClient,
    NfsMount,
    NfsServerExport,
    StorageModel,
)

# Ownership the nfs_exports role applies to intermediate export directories
# and, by default, to export paths that declare nothing (T-085). Matches the
# automation uid/gid contract (T-048).
DEFAULT_EXPORT_OWNER = 1000
DEFAULT_EXPORT_GROUP = 1000
DEFAULT_EXPORT_MODE = "0755"
# Mode a shared-space export must declare: setgid + group-write, so files
# created through any member's mount inherit the share group (T-084/T-085).
SFTP_SHARED_EXPORT_MODE = "2775"


def _resolve_network(
    host: HostInventory, defaults: NetworkConfig | None
) -> HostNetwork | None:
    # resolve_host_network owns the merge + validation; None = host did not
    # opt in.
    resolved = resolve_host_network(host, defaults)
    if resolved is None:
        return None
    return HostNetwork(
        interface=resolved.interface,
        prefix=resolved.prefix,
        gateway=resolved.gateway,
        nameservers=resolved.nameservers,
    )


def normalize_dns(inventory: DnsInventory) -> DnsModel:
    zones = tuple(
        DnsZone(
            name=zone.name,
            upstreams=tuple(zone.upstreams),
            forwarder_mode=zone.forwarder_mode,
            forwarder_tls_servername=zone.forwarder_tls_servername,
            plaintext_domains=tuple(zone.plaintext_domains),
            tls=zone.tls,
            redirect_to=zone.redirect_to,
        )
        for zone in inventory.zones
    )

    hosts = tuple(
        HostRecord(
            ip=str(host.ip),
            bootstrap_ip=(
                str(host.bootstrap_ip) if host.bootstrap_ip is not None else None
            ),
            name=host.name,
            zones=tuple(host.zones),
            aliases=tuple(host.aliases),
            fqdns=tuple(
                f"{label}.{zone}"
                for zone in host.zones
                for label in [host.name, *host.aliases]
            ),
            deploy_user=host.deploy_user,
            timezone=host.timezone,
            network=_resolve_network(host, inventory.network),
            wildcard=host.wildcard,
            platform=host.platform,
            state=host.state,
            critical=host.critical,
            nixos_guest=host.nixos_guest,
            nixos_gpu=host.nixos_gpu,
            tailscale_routes=(
                tuple(host.tailscale.advertise_routes)
                if host.tailscale is not None
                else None
            ),
            nixos_disko=host.nixos_disko,
            nixos_boot_device=host.nixos_boot_device,
            nixos_admin_keys=tuple(host.nixos_admin_keys),
            nixos_state_version=host.nixos_state_version,
            age_recipient=host.age_recipient,
            controller=host.controller,
            darwin_admin_keys=tuple(host.darwin_admin_keys),
            darwin_state_version=host.darwin_state_version,
            darwin_colima=(
                (
                    host.darwin_colima.cpus,
                    host.darwin_colima.memory_gib,
                    host.darwin_colima.disk_gib,
                )
                if host.darwin_colima is not None
                else None
            ),
        )
        for host in inventory.hosts
    )

    return DnsModel(
        zones=zones,
        hosts=hosts,
        installer_keys=tuple(inventory.nixos_installer_keys),
    )


def normalize_managed_hosts(dns_model: DnsModel) -> ManagedHostsModel:
    """Build the managed-hosts model from DNS hosts whose deploy_user is
    set. The hostname is the host's first FQDN, so day-zero SSH works
    once the /etc/hosts bootstrap block is applied (and once DNS is live
    it keeps working unchanged).

    Also derives ``bootstrap_hosts``: every host (managed or DNS-only)
    that declares a ``bootstrap_ip``. These feed the controller's
    /etc/hosts bootstrap block; the address used is the bootstrap_ip,
    not the canonical DNS IP. A DNS-only host with no bootstrap_ip
    contributes nothing here.
    """
    managed: list[ManagedHost] = []
    bootstrap: list[BootstrapHost] = []
    for host in dns_model.hosts:
        if host.bootstrap_ip is not None:
            if not host.fqdns:
                raise ValueError(
                    f"host {host.name} declares bootstrap_ip but has no "
                    f"FQDN; add at least one zone"
                )
            bootstrap.append(
                BootstrapHost(
                    name=host.name,
                    hostname=host.fqdns[0],
                    ip=host.bootstrap_ip,
                )
            )
        if not host.has_deploy_user:
            continue
        # Dormant hosts keep their bootstrap /etc/hosts entry (name resolution
        # is harmless) but get no connection metadata: deploy dispatch cannot
        # target them (T-091).
        if host.is_dormant:
            continue
        if not host.fqdns:
            raise ValueError(
                f"host {host.name} is managed but has no FQDN; "
                f"add at least one zone"
            )
        assert host.deploy_user is not None  # narrow for type checkers
        managed.append(
            ManagedHost(
                name=host.name,
                hostname=host.fqdns[0],
                ip=host.ip,
                deploy_user=host.deploy_user,
            )
        )
    return ManagedHostsModel(
        managed_hosts=tuple(managed),
        bootstrap_hosts=tuple(bootstrap),
    )


def normalize_sops(
    dns_model: DnsModel,
    services_model: ServicesModel,
    secrets_inventory: SecretsInventory,
) -> SopsConfigModel:
    """Build the generated ``.sops.yaml`` model: one creation_rule per distinct
    secret source, whose recipients are the operator keys plus the age recipient
    of every host that references that secret (T-080). A documented crosscut
    over services (secret->host map) and dns (age recipients). A host with no
    age recipient yet is omitted from its rules' recipients; the gap is
    surfaced by ``sops_recipient_diagnostics``.
    """
    recipient_by_host = {
        host.name: host.age_recipient
        for host in dns_model.hosts
        if host.age_recipient is not None
    }
    operators = tuple(secrets_inventory.operators)

    hosts_by_source: dict[str, list[str]] = {}
    for source in services_model.secret_sources:
        hosts_by_source.setdefault(source.source, []).append(source.host)

    rules: list[SopsRule] = []
    for source, hosts in hosts_by_source.items():
        host_recipients = sorted(
            {
                recipient_by_host[host]
                for host in hosts
                if host in recipient_by_host
            }
        )
        ordered: list[str] = []
        for recipient in (*operators, *host_recipients):
            if recipient not in ordered:
                ordered.append(recipient)
        rules.append(
            SopsRule(
                # Anchor at a path-component boundary, not the string start:
                # sops matches path_regex against the file's ABSOLUTE path, so
                # a leading ^ would never match (T-080).
                path_regex=f"(^|/){re.escape(source)}$",
                recipients=tuple(ordered),
            )
        )

    return SopsConfigModel(rules=tuple(rules))


class _Dependency(NamedTuple):
    provider: str
    kind: Literal["mount", "egress", "dns"]
    # None for the fleet resolver, which every active managed host uses.
    dependent: str | None
    export_id: str | None = None


def _active_dependencies(
    dns_model: DnsModel,
    storage_model: StorageModel,
    services_model: ServicesModel,
) -> tuple[_Dependency, ...]:
    """What active hosts need from other hosts: NFS exports, the egress
    gateway, the fleet resolver. A documented crosscut over dns (state) +
    storage (exports/mounts) + services (egress, coredns)."""
    dormant = {host.name for host in dns_model.hosts if host.is_dormant}
    dependencies: list[_Dependency] = []

    for client, mounts in storage_model.mounts_by_host:
        if client in dormant:
            continue
        for mount in mounts:
            dependencies.append(
                _Dependency(mount.server, "mount", client, mount.export_id)
            )

    egress = services_model.egress
    if egress is not None:
        for host in sorted(services_model.tunnel_services_by_host):
            if host not in dormant:
                dependencies.append(_Dependency(egress.gateway, "egress", host))

    # The fleet resolver (layering ADR: DNS before everything). Derivation
    # mirrors the managed-hosts builder.
    coredns_hosts = _platform_hosts(services_model, {"coredns"}) or tuple(
        host.name for host in dns_model.hosts if host.name == "coredns"
    )
    active_managed = any(
        (host.has_deploy_user or host.is_nixos) and not host.is_dormant
        for host in dns_model.hosts
    )
    if active_managed:
        for name in coredns_hosts:
            dependencies.append(_Dependency(name, "dns", None))

    return tuple(dependencies)


def derive_critical_hosts(
    dns_model: DnsModel,
    storage_model: StorageModel,
    services_model: ServicesModel,
) -> frozenset[str]:
    """Hosts another active host depends on (T-129)."""
    return frozenset(
        dependency.provider
        for dependency in _active_dependencies(
            dns_model, storage_model, services_model
        )
        if dependency.dependent != dependency.provider
    )


def validate_dormant_dependencies(
    dns_model: DnsModel,
    storage_model: StorageModel,
    services_model: ServicesModel,
) -> None:
    """Reject a dormant host that active hosts still depend on (T-091).

    Dormancy skips deploy dispatch, so an active dependent would be deployed
    against infrastructure declared down. All-dormant dependents are fine:
    parking a server with all its clients is a consistent declaration.
    """
    dormant = {host.name for host in dns_model.hosts if host.is_dormant}
    if not dormant:
        return

    owed = [
        dependency
        for dependency in _active_dependencies(
            dns_model, storage_model, services_model
        )
        if dependency.provider in dormant
    ]
    problems = [
        f"active host '{dependency.dependent}' mounts export "
        f"'{dependency.export_id}' from dormant host '{dependency.provider}'"
        for dependency in owed
        if dependency.kind == "mount"
    ]
    tunnel_hosts = [
        dependency.dependent for dependency in owed if dependency.kind == "egress"
    ]
    if tunnel_hosts:
        gateway = next(d.provider for d in owed if d.kind == "egress")
        problems.append(
            f"dormant host '{gateway}' is the egress gateway for "
            f"tunneled services on active hosts: "
            f"{', '.join(tunnel_hosts)}"
        )
    problems.extend(
        f"dormant host '{dependency.provider}' is the fleet DNS resolver; the "
        f"active fleet cannot depend on a host declared down"
        for dependency in owed
        if dependency.kind == "dns"
    )

    if problems:
        formatted = "; ".join(problems)
        raise ValueError(
            f"dormant hosts still owe the active fleet: {formatted} -- "
            f"wake the host (drop state: dormant) or park its dependents too"
        )


# Pinned nixpkgs the generated flake builds against; exact rev frozen by
# flake.lock (T-075).
NIXPKGS_REF = "github:NixOS/nixpkgs/nixos-26.05"
# Deliberately separate from NIXPKGS_REF: stateVersion is pinned at install and
# must NOT move when the nixpkgs pin is bumped (it guards stateful defaults).
# Per-host override: nixos_state_version (T-078).
DEFAULT_NIXOS_STATE_VERSION = "25.05"
DARWIN_NIXPKGS_REF = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin"
NIX_DARWIN_REF = "github:nix-darwin/nix-darwin/nix-darwin-26.05"
NIX_HOMEBREW_REF = "github:zhaofengli/nix-homebrew"
COLIMA_YIELD_PATH = "/etc/medusa/colima-yield"
DEFAULT_DARWIN_STATE_VERSION = 7
SFTP_CHROOT_ROOT = "/srv/sftp"
# Subdir inside each member's chroot where shared spaces mount (T-084):
# /srv/sftp/<member>/shared/<share-name>.
SFTP_SHARED_SUBDIR = "shared"


def _shared_mountpoint(member: str, share_name: str) -> str:
    return f"{SFTP_CHROOT_ROOT}/{member}/{SFTP_SHARED_SUBDIR}/{share_name}"


class _StackDelivery(NamedTuple):
    stacks_by_host: dict[str, list[NixosStack]]
    deploy_configs_by_host: dict[str, list[NixosStagedConfig]]
    data_dirs_by_host: dict[str, list]
    secrets_by_host: dict
    insecure_registries_by_host: dict[str, tuple[str, ...]]


def _stack_delivery(
    host_names: set[str],
    services_model: ServicesModel,
    homepage_model: HomepageModel | None,
    monitoring_model: MonitoringModel | None,
    secret_ciphertexts: dict[str, str] | None,
) -> _StackDelivery:
    """Stacks, staged configs, data dirs and secrets for the hosts that run
    compose under medusa: shared by the NixOS and darwin platforms."""
    stacks_by_host: dict[str, list[NixosStack]] = {}
    # Keyed by (host, stack), NOT stack name alone: stack names repeat across
    # hosts (three fleet hosts run an `infrastructure` stack), and a name-only
    # key would hand every host the union of same-named stacks' env files --
    # including another host's values for a file both stacks declare.
    env_by_stack: dict[tuple[str, str], list] = {}
    for env_file in services_model.env_files:
        if env_file.stack is not None:
            env_by_stack.setdefault(
                (env_file.host, env_file.stack), []
            ).append(env_file)
    for compose_file in services_model.compose:
        if compose_file.host not in host_names:
            continue
        if compose_file.stack is None:
            # The sync/unit naming assumes a stack dir; reject loudly rather
            # than guess a layout for a stackless service group.
            raise ValueError(
                f"host '{compose_file.host}' has compose services without a "
                f"stack; NixOS hosts require stacked services (T-087)"
            )
        stacks_by_host.setdefault(compose_file.host, []).append(
            NixosStack(
                name=compose_file.stack,
                unit_suffix=compose_file.stack.replace("/", "-"),
                compose_file=compose_file,
                env_files=tuple(
                    sorted(
                        env_by_stack.get(
                            (compose_file.host, compose_file.stack), ()
                        ),
                        key=lambda item: item.path,
                    )
                ),
                external_networks=_external_names(compose_file.networks),
                external_volumes=_external_names(compose_file.volumes),
            )
        )

    # In-fleet insecure registries: an image registry that is itself a fleet
    # route host is served over plain HTTP behind the fleet proxy, so the
    # PULLING host's docker daemon must trust it. TraefikRoute.host is the
    # MACHINE; the routed FQDN lives in the rule (Host(`fqdn`)).
    fleet_route_hosts = {
        route.rule.removeprefix("Host(`").removesuffix("`)")
        for routes in services_model.traefik_routes_by_host.values()
        for route in routes
        if route.cert_resolver is None and route.redirect_host is None
    }
    insecure_registries_by_host: dict[str, tuple[str, ...]] = {}
    for host_name, stacks in stacks_by_host.items():
        registries = {
            registry
            for stack in stacks
            for service in stack.compose_file.services
            if service.image is not None
            for registry in [service.image.split("/", 1)[0]]
            if registry in fleet_route_hosts
        }
        if registries:
            insecure_registries_by_host[host_name] = tuple(sorted(registries))

    # Config staging (T-087): the per-host artifacts ride the flake tree --
    # the rendered bytes, never
    # re-rendered. traefik/homepage stage into the stack tree (the containers
    # bind them relatively); prometheus targets land under the deploy root. Host derivations mirror the managed-hosts builder (service
    # NAME), so a host migrating platforms keeps the same delivery set.
    def _stack_with_service(host_name: str, service_name: str) -> str:
        for stack in stacks_by_host.get(host_name, ()):
            if any(
                service.name == service_name
                for service in stack.compose_file.services
            ):
                return stack.name
        raise ValueError(
            f"host '{host_name}' should receive the {service_name} config "
            f"but no stack on it contains a service named '{service_name}' "
            f"-- the config is delivered relative to that service's stack "
            f"(T-087)"
        )

    homepage_hosts = set(homepage_model.hosts) if homepage_model else set()
    monitoring_hosts = set(monitoring_model.hosts) if monitoring_model else set()
    stack_configs: dict[tuple[str, str], list[NixosStagedConfig]] = {}
    deploy_configs_by_host: dict[str, list[NixosStagedConfig]] = {}
    for host_name in sorted(host_names):
        engine = services_model.proxies.get(host_name)
        if engine is not None and engine != "traefik":
            raise ValueError(
                f"host '{host_name}' declares proxy engine '{engine}' but "
                f"only traefik has a NixOS config delivery path -- keep this "
                f"host on traefik until that engine is ported (T-087)"
            )
        if engine == "traefik":
            stack_name = _stack_with_service(host_name, "traefik")
            stack_configs.setdefault((host_name, stack_name), []).append(
                NixosStagedConfig(
                    source=f"traefik/{host_name}/dynamic.yaml",
                    dest="traefik/dynamic/medusa-dynamic.yaml",
                )
            )
        auth = services_model.auth_by_host.get(host_name)
        if auth is not None:
            stack_name = _stack_with_service(host_name, auth.service)
            stack_configs.setdefault((host_name, stack_name), []).append(
                NixosStagedConfig(
                    source=f"auth/{host_name}/configuration.yml",
                    dest=f"{auth.engine}/config/configuration.yml",
                )
            )
        if host_name in homepage_hosts:
            stack_name = _stack_with_service(host_name, "homepage")
            stack_configs.setdefault((host_name, stack_name), []).append(
                NixosStagedConfig(
                    source=f"homepage/{host_name}/services.yaml",
                    dest="homepage/config/services.yaml",
                )
            )
        if monitoring_model and host_name in monitoring_model.datasource_hosts:
            stack_name = _stack_with_service(host_name, "grafana")
            stack_configs.setdefault((host_name, stack_name), []).append(
                NixosStagedConfig(
                    source=f"monitoring/{host_name}/grafana-datasources.yaml",
                    dest="grafana/provisioning/datasources/medusa.yaml",
                )
            )
        if host_name in monitoring_hosts:
            deploy_configs_by_host.setdefault(host_name, []).append(
                NixosStagedConfig(
                    source=f"monitoring/{host_name}/prometheus-targets.yaml",
                    dest="monitoring/prometheus-targets.yaml",
                )
            )
            # Unlike traefik/homepage this is not an error when absent:
            # a grafana-only monitoring host has no consumer for the
            # prometheus main config.
            prometheus_stack = next(
                (
                    stack.name
                    for stack in stacks_by_host.get(host_name, ())
                    if any(
                        service.name == "prometheus"
                        for service in stack.compose_file.services
                    )
                ),
                None,
            )
            if prometheus_stack is not None:
                stack_configs.setdefault(
                    (host_name, prometheus_stack), []
                ).extend(
                    [
                        NixosStagedConfig(
                            source=f"monitoring/{host_name}/prometheus.yml",
                            dest="prometheus/prometheus.yml",
                        ),
                        NixosStagedConfig(
                            source=f"monitoring/{host_name}/prometheus-targets.yaml",
                            dest="prometheus/prometheus-targets.yaml",
                        ),
                    ]
                )
    prometheus_label = None
    if monitoring_model is not None:
        jobs = json.dumps(
            [job.model_dump(mode="json") for job in monitoring_model.jobs],
            sort_keys=True,
        )
        digest = hashlib.sha256(jobs.encode()).hexdigest()[:16]
        prometheus_label = f"medusa.config-hash={digest}"
    for (host_name, stack_name), configs in stack_configs.items():
        if prometheus_label is not None and any(
            config.dest == "prometheus/prometheus-targets.yaml" for config in configs
        ):
            stacks_by_host[host_name] = [
                _with_config_label(stack, "prometheus", prometheus_label)
                if stack.name == stack_name
                else stack
                for stack in stacks_by_host[host_name]
            ]
        stacks_by_host[host_name] = [
            (
                stack.model_copy(
                    update={"config_files": tuple(sorted(configs, key=lambda c: c.dest))}
                )
                if stack.name == stack_name
                else stack
            )
            for stack in stacks_by_host[host_name]
        ]

    data_dirs_by_host: dict[str, list] = {}
    for data_dir in services_model.data_dirs:
        data_dirs_by_host.setdefault(data_dir.host, []).append(data_dir)

    secret_ciphertexts = secret_ciphertexts or {}
    secrets_by_host = _nixos_secrets_by_host(
        services_model, host_names, secret_ciphertexts
    )
    return _StackDelivery(
        stacks_by_host,
        deploy_configs_by_host,
        data_dirs_by_host,
        secrets_by_host,
        insecure_registries_by_host,
    )


def normalize_nixos(
    dns_model: DnsModel,
    storage_model: StorageModel,
    services_model: ServicesModel,
    native_model: NativeModel | None = None,
    disko_sources: dict[str, str] | None = None,
    secret_ciphertexts: dict[str, str] | None = None,
    homepage_model: HomepageModel | None = None,
    monitoring_model: MonitoringModel | None = None,
    managed_hosts_model: ManagedHostsModel | None = None,
    flake_lock: str | None = None,
) -> NixosModel:
    """Partition the fleet by platform and build the per-host NixOS modules the
    Nix renderer formats. Crosscuts dns + storage + services + native services,
    gathered here so the renderer stays formatting-only (renderer contract).
    Empty when no host is on the NixOS platform. See T-073, T-074, T-076,
    T-087."""
    mounts_by_host = dict(storage_model.mounts_by_host)
    nixos_names = {host.name for host in dns_model.hosts if host.is_nixos}
    critical_hosts = derive_critical_hosts(dns_model, storage_model, services_model)

    # Tunnel-routing client (T-087/D6): a NixOS host running `egress: tunnel`
    # services gets nft marking + fail-closed policy routing, derived from the
    # resolved EgressGateway.
    tunnel_by_host: dict[str, NixosTunnelClient] = {}
    for host_name in services_model.tunnel_services_by_host:
        if host_name not in nixos_names:
            continue
        egress = services_model.egress
        if egress is None:
            # normalize_services resolves the gateway whenever a tunneled
            # service exists; this is a consistency failure, not a user error.
            raise ValueError(
                f"host '{host_name}' runs tunneled services but no egress "
                f"gateway was resolved"
            )
        tunnel_by_host[host_name] = NixosTunnelClient(
            network_name=egress.network_name,
            tunnel_subnet=egress.tunnel_subnet,
            gateway_address=egress.gateway_address,
            fwmark=egress.fwmark,
            table=egress.table,
            lan_subnets=egress.lan_subnets,
        )

    coredns_hosts = _platform_hosts(services_model, {"coredns"}) or tuple(
        host.name for host in dns_model.hosts if host.name == "coredns"
    )
    # CoreDNS on NixOS (T-056): runs on the generated Corefile + lan.hosts.
    nixos_coredns_hosts = {
        name for name in coredns_hosts if name in nixos_names
    }

    # NFS export server on NixOS (T-096).
    zfs_roots_by_server = dict(storage_model.zfs_roots)
    zfs_arc_max_by_server = dict(storage_model.zfs_arc_max_mib)
    nfs_by_host: dict[str, NixosNfsServer] = {}
    for server, server_exports in storage_model.exports_by_server:
        if server not in nixos_names:
            continue
        zfs_roots = zfs_roots_by_server.get(server, ())
        nfs_by_host[server] = NixosNfsServer(
            exports=server_exports,
            zfs_pools=tuple(root.lstrip("/") for root in zfs_roots),
            # Must be stable across rebuilds: a changed hostid forces
            # `zpool import -f` (T-096).
            host_id=(
                hashlib.sha256(server.encode()).hexdigest()[:8]
                if zfs_roots
                else None
            ),
            zfs_arc_max_bytes=(
                zfs_arc_max_by_server[server] * 1024 * 1024
                if server in zfs_arc_max_by_server
                else None
            ),
        )

    (
        stacks_by_host,
        deploy_configs_by_host,
        data_dirs_by_host,
        secrets_by_host,
        insecure_registries_by_host,
    ) = _stack_delivery(
        nixos_names,
        services_model,
        homepage_model,
        monitoring_model,
        secret_ciphertexts,
    )

    # Shared WireGuard egress gateway (T-066 port). The T-080 seam already
    # routes the gateway's WireGuard secret here, so staged_secrets need no
    # special-casing. The dedicated-host contract is ENFORCED here: the kill-switch forward chain (policy drop)
    # would silently break a co-located stack's forwarded traffic.
    egress_gateway_by_host: dict[str, NixosEgressGateway] = {}
    egress = services_model.egress
    if egress is not None and egress.gateway in nixos_names:
        if stacks_by_host.get(egress.gateway):
            stack_names = ", ".join(
                sorted(stack.name for stack in stacks_by_host[egress.gateway])
            )
            raise ValueError(
                f"host '{egress.gateway}' is the WireGuard egress gateway and "
                f"must be dedicated: its kill-switch forward chain (policy "
                f"drop) would break the forwarded traffic of co-located "
                f"compose stacks ({stack_names}) -- move those stacks to "
                f"another host"
            )
        egress_gateway_by_host[egress.gateway] = NixosEgressGateway(
            interface=egress.interface
        )


    sftp_users_by_host: dict[str, tuple[NativeSftpUser, ...]] = {}
    sftp_shares_by_host: dict[str, tuple[NativeSftpShare, ...]] = {}
    if native_model is not None:
        sftp_users_by_host = {
            service.host: service.users for service in native_model.sftp
        }
        sftp_shares_by_host = {
            service.host: service.shares for service in native_model.sftp
        }

    # Control-plane seat (T-099). Compute-sterile by ADR rule: inventory's
    # reach into the deploy seat is its own control-plane module and nothing
    # else, so every workload duty is rejected loudly here. The module data
    # reshapes the same managed/bootstrap derivation the aliases and
    # /etc/hosts artifacts consume (no fact derived twice).
    controller_by_host: dict[str, NixosController] = {}
    for host in dns_model.hosts:
        if not host.controller:
            continue
        duties: list[str] = []
        if stacks_by_host.get(host.name):
            stack_names = ", ".join(
                sorted(stack.name for stack in stacks_by_host[host.name])
            )
            duties.append(f"compose stacks ({stack_names})")
        if services_model.traefik_routes_by_host.get(host.name):
            duties.append("proxy routes")
        if any(server == host.name for server, _ in storage_model.exports_by_server):
            duties.append("NFS exports")
        if sftp_users_by_host.get(host.name):
            duties.append("native sftp services")
        if egress is not None and egress.gateway == host.name:
            duties.append("the egress gateway role")
        if host.name in nixos_coredns_hosts:
            duties.append("the coredns role")
        if duties:
            raise ValueError(
                f"host '{host.name}' is the controller and must stay "
                f"compute-sterile, but carries {'; '.join(duties)} -- move "
                f"these to another host (T-099)"
            )
        controller_by_host[host.name] = NixosController(
            etc_hosts=(
                managed_hosts_model.bootstrap_hosts if managed_hosts_model is not None else ()
            ),
            ssh_aliases=tuple(
                NixosSshAlias(
                    name=managed.name,
                    hostname=managed.hostname,
                    user=managed.deploy_user,
                )
                for managed in (
                    managed_hosts_model.managed_hosts if managed_hosts_model is not None else ()
                )
                if managed.name != host.name
            ),
        )

    disko_sources = disko_sources or {}
    for host in dns_model.hosts_by_platform("nixos"):
        if host.nixos_disko and host.name not in disko_sources:
            raise ValueError(
                f"host '{host.name}' sets nixos_disko but no disko layout was "
                f"found at inventory/nixos/disko/{host.name}.nix -- author it "
                f"(disk layout is operator territory; see the example in the "
                f"medusa repo's templates/nixos/disko/example.nix)"
            )

    hosts = tuple(
        NixosHost(
            name=host.name,
            hostname=host.name,
            timezone=host.timezone,
            insecure_registries=insecure_registries_by_host.get(host.name, ()),
            network=_nixos_network(host),
            file_systems=tuple(
                NixosMount(
                    mountpoint=mount.mountpoint,
                    device=mount.source,
                    fs_type=mount.type,
                    options=mount.options,
                )
                for mount in mounts_by_host.get(host.name, ())
            ),
            stacks=tuple(
                sorted(
                    stacks_by_host.get(host.name, ()),
                    key=lambda item: item.name,
                )
            ),
            data_dirs=tuple(data_dirs_by_host.get(host.name, ())),
            egress_gateway=egress_gateway_by_host.get(host.name),
            coredns=host.name in nixos_coredns_hosts,
            node_exporter_port=NODE_EXPORTER_PORT,
            nfs=nfs_by_host.get(host.name),
            tunnel=tunnel_by_host.get(host.name),
            deploy_configs=tuple(deploy_configs_by_host.get(host.name, ())),
            staged_secrets=secrets_by_host.get(host.name, _NO_SECRETS)[0],
            secret_env_files=secrets_by_host.get(host.name, _NO_SECRETS)[1],
            secret_files=secrets_by_host.get(host.name, _NO_SECRETS)[2],
            sftp_users=sftp_users_by_host.get(host.name, ()),
            sftp_shares=sftp_shares_by_host.get(host.name, ()),
            sftp_chroot_root=(
                SFTP_CHROOT_ROOT if sftp_users_by_host.get(host.name) else None
            ),
            qemu_guest_agent=host.nixos_guest == "vm",
            boot_loader=host.nixos_guest != "lxc",
            boot_bios_device=host.nixos_boot_device,
            nvidia_gpu=host.nixos_gpu == "nvidia",
            tailscale_routes=host.tailscale_routes,
            state_version=host.nixos_state_version or DEFAULT_NIXOS_STATE_VERSION,
            admin_user=host.deploy_user,
            admin_keys=host.nixos_admin_keys,
            disko_module=(
                f"../disko/{host.name}.nix" if host.nixos_disko else None
            ),
            disko_source=(
                disko_sources.get(host.name) if host.nixos_disko else None
            ),
            deploy_target=_nixos_deploy_target(host),
            dormant=host.is_dormant,
            critical=(
                host.critical
                if host.critical is not None
                else host.name in critical_hosts or host.name in controller_by_host
            ),
            controller=controller_by_host.get(host.name),
        )
        for host in dns_model.hosts_by_platform("nixos")
    )
    if flake_lock is not None:
        _validate_flake_lock(flake_lock)

    return NixosModel(
        nixpkgs_ref=NIXPKGS_REF,
        hosts=hosts,
        installer_keys=dns_model.installer_keys,
        flake_lock=flake_lock,
    )


def _validate_flake_lock(
    flake_lock: str,
    expected: dict[str, str] | None = None,
    path: str = "inventory/nixos/flake.lock",
) -> None:
    """Reject a lock that cannot pin the generated flake: unparseable, or
    locking an input against a different ref than the flake wants (a stale
    lock would otherwise only fail at deploy time)."""
    hint = "run 'medusactl lock-update' and commit the result"
    for input_name, wanted in (expected or {"nixpkgs": NIXPKGS_REF}).items():
        try:
            lock = json.loads(flake_lock)
            node = lock["nodes"][lock["nodes"][lock["root"]]["inputs"][input_name]]
            original = node["original"]
            locked_ref = f"{original['type']}:{original['owner']}/{original['repo']}"
            if "ref" in original:
                locked_ref += f"/{original['ref']}"
        except (ValueError, KeyError, TypeError) as error:
            raise ValueError(
                f"{path} is not a usable flake lock -- {hint}"
            ) from error
        if locked_ref != wanted:
            raise ValueError(
                f"{path} pins {input_name} to '{locked_ref}' but the generated "
                f"flake wants '{wanted}' -- {hint}"
            )


def _with_config_label(stack, service_name: str, label: str):
    """Prometheus reads its targets only at start: the label recreates it."""
    services = tuple(
        service.model_copy(update={"config_label": label})
        if service.name == service_name
        else service
        for service in stack.compose_file.services
    )
    compose_file = stack.compose_file.model_copy(update={"services": services})
    return stack.model_copy(update={"compose_file": compose_file})


def _param_file_uri(host_name: str, name: str, files: dict[str, bytes]) -> str:
    data = files.get(name)
    if data is None:
        raise ValueError(
            f"models on '{host_name}': param file inventory/darwin/models/{name} "
            f"does not exist"
        )
    mime = MODEL_FILE_TYPES[pathlib.PurePosixPath(name).suffix]
    return f"data:{mime};base64,{base64.b64encode(data).decode()}"


def _darwin_models(
    host_name: str,
    home: str,
    native: NativeModels | None,
    requirements: dict[str, str],
    files: dict[str, bytes],
) -> DarwinModels | None:
    if native is None:
        return None
    envs: dict[str, DarwinModelEnvironment] = {}
    for env in native.environments:
        text = requirements.get(env.requirements)
        if text is None:
            raise ValueError(
                f"models on '{host_name}': environment '{env.name}' needs "
                f"inventory/darwin/models/{env.requirements}"
            )
        if "--hash=sha256:" not in text:
            raise ValueError(
                f"inventory/darwin/models/{env.requirements} is not hash-pinned; "
                f"generate it with 'uv pip compile --generate-hashes "
                f"--python-platform aarch64-apple-darwin'"
            )
        digest = hashlib.sha256(f"{env.python}\0{text}".encode()).hexdigest()[:12]
        envs[env.name] = DarwinModelEnvironment(
            name=env.name,
            python_package="python" + env.python.replace(".", ""),
            requirements=text,
            path=f"{home}/.local/share/medusa-models/{env.name}-{digest}",
        )
    servers = tuple(
        DarwinModelServer(
            name=server.name,
            cmd=shlex.join(
                (
                    *((COLIMA_YIELD_PATH,) if server.yield_colima else ()),
                    f"{envs[server.environment].path}/bin/{server.command[0]}",
                    *server.command[1:],
                )
            ),
            upstream_model=server.upstream_model,
            params=tuple(
                sorted(
                    (
                        *server.params,
                        *(
                            (key, _param_file_uri(host_name, name, files))
                            for key, name in server.param_files
                        ),
                    )
                )
            ),
            strip_params=server.strip_params,
            check_endpoint=server.check_endpoint,
            ttl=server.ttl,
            yield_colima=server.yield_colima,
        )
        for server in native.servers
    )
    return DarwinModels(
        port=native.port,
        allow_ips=native.allow_ips,
        packages=native.packages,
        environments=tuple(envs.values()),
        servers=servers,
    )


def _reject_darwin_only_nixos_features(
    darwin_names: set[str],
    services_model: ServicesModel,
    delivery: _StackDelivery,
) -> None:
    for host_name in sorted(darwin_names):
        unsupported = []
        if delivery.data_dirs_by_host.get(host_name):
            unsupported.append(
                "data_owner (Colima's shared folders don't keep the ownership)"
            )
        if services_model.tunnel_services_by_host.get(host_name):
            unsupported.append("egress: tunnel (needs the NixOS firewall)")
        if services_model.egress is not None and (
            services_model.egress.gateway == host_name
        ):
            unsupported.append("the egress gateway role")
        if delivery.deploy_configs_by_host.get(host_name):
            unsupported.append("prometheus (its targets ship only to NixOS hosts)")
        if unsupported:
            raise ValueError(
                f"darwin host '{host_name}' cannot run: {'; '.join(unsupported)}"
            )


def _netmask(prefix: int) -> str:
    bits = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return ".".join(str((bits >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def normalize_darwin(
    dns_model: DnsModel,
    extra_sources: dict[str, str] | None = None,
    flake_lock: str | None = None,
    native_model: NativeModel | None = None,
    services_model: ServicesModel | None = None,
    homepage_model: HomepageModel | None = None,
    monitoring_model: MonitoringModel | None = None,
    secret_ciphertexts: dict[str, str] | None = None,
    model_requirements: dict[str, str] | None = None,
    model_files: dict[str, bytes] | None = None,
) -> DarwinModel:
    """Build the per-host nix-darwin configs ``render_darwin`` formats
    (T-133). Empty when no host sets ``platform: darwin``."""
    extra_sources = extra_sources or {}
    native_casks = native_model.casks if native_model else ()
    casks_by_host = {entry.host: entry.casks for entry in native_casks}
    models_by_host = {
        entry.host: entry for entry in (native_model.models if native_model else ())
    }
    model_requirements = model_requirements or {}
    native_apps = native_model.apps if native_model else ()
    apps_by_host = {
        entry.host: tuple(DarwinApp(**app.model_dump()) for app in entry.apps)
        for entry in native_apps
    }
    darwin_names = {host.name for host in dns_model.hosts_by_platform("darwin")}
    delivery = (
        _stack_delivery(
            darwin_names,
            services_model,
            homepage_model,
            monitoring_model,
            secret_ciphertexts,
        )
        if services_model is not None
        else None
    )
    if delivery is not None:
        _reject_darwin_only_nixos_features(darwin_names, services_model, delivery)
    hosts: list[DarwinHost] = []
    for host in dns_model.hosts_by_platform("darwin"):
        assert host.deploy_user is not None
        stacks: tuple = ()
        secrets: tuple = _NO_SECRETS
        colima = None
        if delivery is not None:
            stacks = tuple(
                sorted(
                    delivery.stacks_by_host.get(host.name, ()),
                    key=lambda item: item.name,
                )
            )
            secrets = delivery.secrets_by_host.get(host.name, _NO_SECRETS)
        if stacks or host.darwin_colima is not None:
            cpus, memory_gib, disk_gib = host.darwin_colima or (4, 6, 100)
            colima = DarwinColima(
                cpus=cpus,
                memory_gib=memory_gib,
                disk_gib=disk_gib,
                insecure_registries=(
                    delivery.insecure_registries_by_host.get(host.name, ())
                    if delivery is not None
                    else ()
                ),
            )
        network = None
        if host.network is not None:
            if ":" in host.ip:
                raise ValueError(
                    f"host '{host.name}': darwin network pinning supports "
                    f"IPv4 only"
                )
            network = DarwinNetwork(
                interface=host.network.interface,
                ip=host.ip,
                netmask=_netmask(host.network.prefix),
                gateway=host.network.gateway,
                nameservers=host.network.nameservers,
            )
        models = _darwin_models(
            host.name,
            f"/Users/{host.deploy_user}",
            models_by_host.get(host.name),
            model_requirements,
            model_files or {},
        )
        if models is not None and any(s.yield_colima for s in models.servers):
            if colima is None:
                raise ValueError(
                    f"darwin host '{host.name}': a model yields Colima but the "
                    f"host runs no stacks"
                )
        hosts.append(
            DarwinHost(
                name=host.name,
                deploy_user=host.deploy_user,
                deploy_target=_nixos_deploy_target(host),
                critical=host.critical is True,
                dormant=host.is_dormant,
                admin_keys=host.darwin_admin_keys,
                state_version=(
                    host.darwin_state_version or DEFAULT_DARWIN_STATE_VERSION
                ),
                timezone=host.timezone,
                network=network,
                node_exporter_port=NODE_EXPORTER_PORT,
                extra_source=extra_sources.get(host.name),
                casks=casks_by_host.get(host.name, ()),
                apps=apps_by_host.get(host.name, ()),
                colima=colima,
                models=models,
                stacks=stacks,
                staged_secrets=secrets[0],
                secret_env_files=secrets[1],
                secret_files=secrets[2],
            )
        )
    if hosts and flake_lock is not None:
        _validate_flake_lock(
            flake_lock,
            {
                "nixpkgs": DARWIN_NIXPKGS_REF,
                "nix-darwin": NIX_DARWIN_REF,
                "nix-homebrew": NIX_HOMEBREW_REF,
            },
            "inventory/darwin/flake.lock",
        )
    return DarwinModel(
        nixpkgs_ref=DARWIN_NIXPKGS_REF,
        nix_darwin_ref=NIX_DARWIN_REF,
        nix_homebrew_ref=NIX_HOMEBREW_REF,
        hosts=tuple(hosts),
        flake_lock=flake_lock if hosts else None,
    )


def normalize_native(
    inventory: NativeServicesInventory,
    dns_model: DnsModel,
    storage_model: StorageModel,
) -> NativeModel:
    """Validate + derive host-native services (currently SFTP; T-076). A native
    service must target a ``platform: nixos`` host; other targets are rejected
    with a clear diagnostic.
    Each user's storage ref resolves against storage.yaml and must sit under
    the derived, root-owned chroot (OpenSSH correctness). Authorized keys are
    public-key material carried verbatim as plain inventory data (T-078)."""
    hosts_by_name = {host.name: host for host in dns_model.hosts}
    mounts_by_host = dict(storage_model.mounts_by_host)
    exports_by_id = {export.id: export for export in storage_model.exports}

    casks: list[NativeCasks] = []
    for casks_service in inventory.casks_services:
        host = hosts_by_name.get(casks_service.host)
        if host is None:
            raise ValueError(
                f"native service references unknown host: {casks_service.host}"
            )
        if not host.is_darwin:
            raise ValueError(
                f"native service 'casks' on host '{casks_service.host}' "
                f"requires platform: darwin"
            )
        casks.append(
            NativeCasks(host=casks_service.host, casks=tuple(casks_service.casks))
        )

    apps: list[NativeApps] = []
    for apps_service in inventory.apps_services:
        host = hosts_by_name.get(apps_service.host)
        if host is None:
            raise ValueError(
                f"native service references unknown host: {apps_service.host}"
            )
        if not host.is_darwin:
            raise ValueError(
                f"native service 'apps' on host '{apps_service.host}' "
                f"requires platform: darwin"
            )
        apps.append(
            NativeApps(
                host=apps_service.host,
                apps=tuple(
                    NativeApp(app=app.app, url=app.url, sha256=app.sha256)
                    for app in apps_service.apps
                ),
            )
        )

    models: list[NativeModels] = []
    for models_service in inventory.models_services:
        host = hosts_by_name.get(models_service.host)
        if host is None:
            raise ValueError(
                f"native service references unknown host: {models_service.host}"
            )
        if not host.is_darwin:
            raise ValueError(
                f"native service 'models' on host '{models_service.host}' "
                f"requires platform: darwin"
            )
        allow_ips = []
        for caller in models_service.allow:
            caller_host = hosts_by_name.get(caller)
            if caller_host is None:
                raise ValueError(
                    f"models on '{models_service.host}' allow unknown host "
                    f"'{caller}'"
                )
            allow_ips.append(caller_host.ip)
        models.append(
            NativeModels(
                host=models_service.host,
                port=models_service.port,
                allow_ips=tuple(allow_ips),
                packages=tuple(models_service.packages),
                environments=tuple(
                    NativeModelEnvironment(
                        name=env.name, python=env.python, requirements=env.requirements
                    )
                    for env in models_service.environments
                ),
                servers=tuple(
                    NativeModelServer(
                        name=model.name,
                        environment=model.environment,
                        command=tuple(model.command),
                        upstream_model=model.upstream_model,
                        params=tuple(sorted(model.params.items())),
                        param_files=tuple(sorted(model.param_files.items())),
                        strip_params=tuple(model.strip_params),
                        check_endpoint=model.check_endpoint,
                        ttl=model.ttl,
                        yield_colima=model.yield_colima,
                    )
                    for model in models_service.models
                ),
            )
        )

    services: list[NativeSftpService] = []
    for service in inventory.sftp_services:
        host = hosts_by_name.get(service.host)
        if host is None:
            raise ValueError(
                f"native service references unknown host: {service.host}"
            )
        if not host.is_nixos:
            raise ValueError(
                f"native service '{service.type}' on host '{service.host}' "
                f"requires platform: nixos. Set the platform on the host or "
                f"drop the native service."
            )

        host_mounts = {mount.id: mount for mount in mounts_by_host.get(service.host, ())}
        users: list[NativeSftpUser] = []
        for user in service.users:
            chroot = f"{SFTP_CHROOT_ROOT}/{user.name}"
            mount = host_mounts.get(user.storage)
            if mount is None:
                raise ValueError(
                    f"sftp user '{user.name}' on '{service.host}' references "
                    f"storage '{user.storage}', which is not mounted on that host"
                )
            if not (
                mount.mountpoint == chroot
                or mount.mountpoint.startswith(f"{chroot}/")
            ):
                raise ValueError(
                    f"sftp user '{user.name}' storage '{user.storage}' is mounted "
                    f"at {mount.mountpoint}, outside the user's chroot {chroot}. "
                    f"Mount it under {chroot}/ so the writable area sits inside the "
                    f"root-owned chroot."
                )
            # A pinned uid is a promise about the export's file ownership --
            # cross-check so a mismatch fails at render time, not as a runtime
            # Permission denied after a deploy re-owns the dir (T-085).
            if user.uid is not None:
                export = exports_by_id[mount.export_id]
                if export.owner != user.uid:
                    raise ValueError(
                        f"sftp user '{user.name}' has uid {user.uid} but export "
                        f"'{export.id}' declares owner {export.owner}; set "
                        f"owner: {user.uid} on the export in storage.yaml so "
                        f"deploys converge the directory to the user"
                    )
            users.append(
                NativeSftpUser(
                    name=user.name,
                    chroot=chroot,
                    home=mount.mountpoint,
                    uid=user.uid,
                    authorized_keys=tuple(user.authorized_keys),
                )
            )

        # Storage declarations live ONLY in storage.yaml: the share block
        # declares just the group concept; cross-check the two files here.
        mounts_by_mountpoint = {
            mount.mountpoint: mount for mount in host_mounts.values()
        }
        shares: list[NativeSftpShare] = []
        for share in service.shared:
            members = tuple(share.members or (user.name for user in service.users))
            member_exports: set[str] = set()
            for member in members:
                mountpoint = _shared_mountpoint(member, share.name)
                mount = mounts_by_mountpoint.get(mountpoint)
                if mount is None:
                    raise ValueError(
                        f"sftp shared space '{share.name}' on '{service.host}' "
                        f"has no mount for member '{member}': author one in "
                        f"storage.yaml with mountpoint {mountpoint} (one mount "
                        f"per member, all referencing the share's export)"
                    )
                member_exports.add(mount.export_id)
            if len(member_exports) > 1:
                formatted = ", ".join(sorted(member_exports))
                raise ValueError(
                    f"sftp shared space '{share.name}' on '{service.host}' "
                    f"mixes exports across members ({formatted}); a shared "
                    f"space is ONE directory, so every member's mount must "
                    f"reference the same export"
                )
            # A share-shaped mount for a non-member would hand out the shared
            # directory without the group membership that governs it.
            non_members = [u.name for u in service.users if u.name not in members]
            intruders = sorted(
                user
                for user in non_members
                if _shared_mountpoint(user, share.name) in mounts_by_mountpoint
            )
            if intruders:
                formatted = ", ".join(intruders)
                raise ValueError(
                    f"storage.yaml mounts shared space '{share.name}' into the "
                    f"chroot of non-member(s): {formatted}. Add them to the "
                    f"share's members or drop the mount."
                )
            # Mutual writability rides the export's group + setgid: the export
            # must declare the share's gid and mode 2775, or every write fails
            # at runtime with Permission denied (T-085).
            export = exports_by_id[next(iter(member_exports))]
            if export.group != share.gid or export.mode != SFTP_SHARED_EXPORT_MODE:
                raise ValueError(
                    f"sftp shared space '{share.name}' (gid {share.gid}) is "
                    f"backed by export '{export.id}' declaring group "
                    f"{export.group}, mode {export.mode}; set group: "
                    f"{share.gid} and mode: \"{SFTP_SHARED_EXPORT_MODE}\" on "
                    f"the export in storage.yaml (setgid + group-write is what "
                    f"makes members able to edit each other's files)"
                )
            shares.append(
                NativeSftpShare(name=share.name, gid=share.gid, members=members)
            )
        services.append(
            NativeSftpService(
                host=service.host, users=tuple(users), shares=tuple(shares)
            )
        )
    return NativeModel(
        sftp=tuple(services),
        casks=tuple(casks),
        apps=tuple(apps),
        models=tuple(models),
    )


def _nixos_deploy_target(host: HostRecord) -> str | None:
    """SSH endpoint for `nixos-rebuild --target-host`, "<user>@<host>". None when
    the host has no managed SSH user (renderable but not reconcilable). Uses the
    canonical fqdn; falls back to the ip when no fqdn is declared. See T-075."""
    if host.deploy_user is None:
        return None
    endpoint = host.fqdns[0] if host.fqdns else host.ip
    return f"{host.deploy_user}@{endpoint}"


def _nixos_network(host: HostRecord) -> NixosNetwork | None:
    # Only hosts that opted into managed networking carry a resolved config;
    # others leave systemd.network untouched (NixOS default applies).
    if host.network is None:
        return None
    return NixosNetwork(
        interface=host.network.interface,
        address=f"{host.ip}/{host.network.prefix}",
        gateway=host.network.gateway,
        nameservers=host.network.nameservers,
    )


_NO_SECRETS: tuple[tuple, tuple, tuple] = ((), (), ())


def _nixos_secrets_by_host(
    services_model: ServicesModel,
    nixos_names: set[str],
    secret_ciphertexts: dict[str, str],
) -> dict[str, tuple]:
    """Reshape SecretSource records into the render-ready host-side-decryption
    shapes (T-087): staged ciphertexts, env files grouped by destination, and
    whole-file secrets. Owner maps here: "service" -> the medusa runtime user,
    "system" -> root."""
    by_host: dict[str, tuple] = {}
    for host in sorted({s.host for s in services_model.secret_sources}):
        if host not in nixos_names:
            continue
        entries = sorted(
            (s for s in services_model.secret_sources if s.host == host),
            key=lambda item: (item.destination, item.setting),
        )
        staged_map: dict[str, str] = {}
        for entry in entries:
            if entry.source not in secret_ciphertexts:
                raise ValueError(
                    f"secret source '{entry.source}' (host '{host}') was not "
                    f"staged for the NixOS render -- the encrypted file must "
                    f"exist under the secrets dir (T-087)"
                )
            staged_map[entry.source.removeprefix("secrets/")] = (
                secret_ciphertexts[entry.source]
            )
        env_files: list[NixosSecretEnvFile] = []
        for destination in sorted({e.destination for e in entries if e.mode == "env"}):
            grouped = [e for e in entries if e.destination == destination]
            env_files.append(
                NixosSecretEnvFile(
                    destination=destination,
                    owner_user="medusa" if grouped[0].owner == "service" else "root",
                    settings=tuple(
                        NixosSecretSetting(
                            setting=e.setting,
                            staged=e.source.removeprefix("secrets/"),
                        )
                        for e in grouped
                    ),
                )
            )
        secret_files = tuple(
            NixosSecretFile(
                destination=e.destination,
                owner_user="medusa" if e.owner == "service" else "root",
                staged=e.source.removeprefix("secrets/"),
            )
            for e in entries
            if e.mode == "file"
        )
        by_host[host] = (
            tuple(
                NixosStagedSecret(staged=staged, ciphertext=ciphertext)
                for staged, ciphertext in sorted(staged_map.items())
            ),
            tuple(env_files),
            secret_files,
        )
    return by_host


def _external_names(resources: dict) -> tuple[str, ...]:
    """Names of stack-level networks/volumes declared ``external: true``.

    Derived from the model so the NixOS stack unit's pre-create step stays
    template-formatting only."""
    return tuple(
        sorted(
            name
            for name, value in resources.items()
            if isinstance(value, dict) and value.get("external")
        )
    )


def _export_path_plan(
    path: str, zfs_roots: tuple[str, ...]
) -> tuple[str | None, tuple[str, ...]]:
    """Derive the (dataset, directories) provisioning plan for an export path.

    Convention (T-071): under a ZFS pool root, the first path segment is a
    dataset and every deeper segment is a plain directory inside it. Returns the
    dataset NAME to ensure (or None) and the absolute paths to create+chown (the
    dataset mountpoint plus deeper dirs, or just the export path when the server
    has no pool root).
    """
    if not zfs_roots:
        return None, (path,)
    if path in zfs_roots:
        # The export targets a pool root itself; it already exists.
        return None, ()
    matches = [root for root in zfs_roots if path.startswith(root + "/")]
    if not matches:
        formatted = ", ".join(zfs_roots)
        raise ValueError(
            f"export path {path} is outside the declared zfs_roots {formatted}"
        )
    zfs_root = matches[0]
    prefix = zfs_root + "/"
    segments = path[len(prefix):].split("/")
    dataset = f"{zfs_root.lstrip('/')}/{segments[0]}"
    directories: list[str] = []
    accumulator = zfs_root
    for segment in segments:
        accumulator = f"{accumulator}/{segment}"
        directories.append(accumulator)
    return dataset, tuple(directories)


def normalize_storage(
    inventory: StorageInventory,
    dns_model: DnsModel,
) -> StorageModel:
    hosts_by_name = {host.name: host for host in dns_model.hosts}
    known_hosts = set(hosts_by_name)

    unknown_servers = sorted(
        {
            export.server
            for export in inventory.exports
            if export.server not in known_hosts
        }
    )
    unknown_config_servers = sorted(
        {
            server.name
            for server in inventory.servers
            if server.name not in known_hosts
        }
    )
    if unknown_config_servers:
        formatted = ", ".join(unknown_config_servers)
        raise ValueError(f"server config references unknown hosts: {formatted}")

    if unknown_servers:
        formatted = ", ".join(unknown_servers)
        raise ValueError(f"exports reference unknown hosts: {formatted}")
    unaddressable_servers = sorted(
        {
            export.server
            for export in inventory.exports
            if not hosts_by_name[export.server].fqdns
        }
    )
    if unaddressable_servers:
        formatted = ", ".join(unaddressable_servers)
        raise ValueError(f"exports reference hosts without FQDNs: {formatted}")

    unknown_clients = sorted(
        {
            host
            for mount in inventory.mounts
            for host in mount.host
            if host not in known_hosts
        }
    )
    if unknown_clients:
        formatted = ", ".join(unknown_clients)
        raise ValueError(f"mounts reference unknown hosts: {formatted}")

    storage_hosts = (
        {export.server for export in inventory.exports}
        | {host for mount in inventory.mounts for host in mount.host}
        | {server.name for server in inventory.servers}
    )
    darwin_storage = sorted(
        storage_hosts & {host.name for host in dns_model.hosts if host.is_darwin}
    )
    if darwin_storage:
        formatted = ", ".join(darwin_storage)
        raise ValueError(
            f"storage references darwin hosts: {formatted}. Exports and "
            f"mounts on darwin are not implemented yet (T-133)."
        )

    exports = {
        export.id: NfsExport(
            id=export.id,
            server=export.server,
            path=export.path,
            options=tuple(export.options),
            owner=export.owner,
            group=export.group,
            mode=export.mode,
        )
        for export in inventory.exports
    }

    zfs_roots_by_server = {
        server.name: tuple(server.zfs_roots)
        for server in inventory.servers
        if server.zfs_roots
    }

    def _realize_mount(mount, host: str) -> NfsMount:
        export = exports[mount.export]
        if host == export.server:
            # Same-host mounts realize as local binds -- loopback NFS
            # deadlocks under memory pressure (T-096). Declared options are
            # NFS transport concerns and do not carry over; on a ZFS server
            # the bind REQUIRES zfs-mount so it can never bind over the
            # unmounted mountpoint dir and silently hit the root fs.
            return NfsMount(
                id=mount.id,
                host=host,
                export_id=mount.export,
                server=export.server,
                server_path=export.path,
                mountpoint=mount.mountpoint,
                type="none",
                options=(
                    ("bind", "x-systemd.requires=zfs-mount.service")
                    if zfs_roots_by_server.get(export.server)
                    else ("bind",)
                ),
                source=export.path,
                server_ip=hosts_by_name[export.server].ip,
                client_ip=hosts_by_name[host].ip,
            )
        return NfsMount(
            id=mount.id,
            host=host,
            export_id=mount.export,
            server=export.server,
            server_path=export.path,
            mountpoint=mount.mountpoint,
            type=mount.type,
            options=tuple(mount.options),
            source=f"{hosts_by_name[export.server].fqdns[0]}:{export.path}",
            server_ip=hosts_by_name[export.server].ip,
            # The export authorizes this client by its canonical IP;
            # the role asserts the live source IP matches (T-059).
            client_ip=hosts_by_name[host].ip,
        )

    mounts = tuple(
        sorted(
            (
                _realize_mount(mount, host)
                for mount in inventory.mounts
                for host in mount.host
            ),
            key=lambda item: (item.host, item.id),
        )
    )

    mounts_by_host: dict[str, list[NfsMount]] = {}
    for mount in mounts:
        mounts_by_host.setdefault(mount.host, []).append(mount)
    mounts_by_host_tuple = tuple(
        (
            host,
            tuple(sorted(mounts_by_host[host], key=lambda item: item.mountpoint)),
        )
        for host in sorted(mounts_by_host)
    )
    exports_by_server: dict[str, list[NfsServerExport]] = {}
    for export in exports.values():
        export_mounts = sorted(
            (mount for mount in inventory.mounts if mount.export == export.id),
            key=lambda item: item.id,
        )
        # Deduped by host: the export authorizes a CLIENT, however many times
        # that client mounts it (T-084; duplicates would trip exportfs). The
        # server itself is never a client -- its mounts are binds (T-096).
        client_hosts = sorted(
            {
                host
                for mount in export_mounts
                for host in mount.host
                if host != export.server
            }
        )
        clients = tuple(
            NfsExportClient(
                host=host,
                fqdn=hosts_by_name[host].fqdns[0],
                # Canonical IP, never bootstrap_ip -- the export must
                # not carry a host's temporary cutover address (T-059).
                ip=hosts_by_name[host].ip,
                options=export.options,
            )
            for host in client_hosts
        )
        dataset, directory_paths = _export_path_plan(
            export.path, zfs_roots_by_server.get(export.server, ())
        )
        # The export path itself converges to the declared ownership; any
        # intermediate dirs (dataset mountpoint above a deeper export) stay
        # automation-owned (T-085).
        directories = tuple(
            ExportDirectory(
                path=path,
                owner=export.owner if path == export.path else DEFAULT_EXPORT_OWNER,
                group=export.group if path == export.path else DEFAULT_EXPORT_GROUP,
                mode=export.mode if path == export.path else DEFAULT_EXPORT_MODE,
            )
            for path in directory_paths
        )
        exports_by_server.setdefault(export.server, []).append(
            NfsServerExport(
                id=export.id,
                path=export.path,
                clients=clients,
                dataset=dataset,
                directories=directories,
            )
        )
    exports_by_server_tuple = tuple(
        (
            server,
            tuple(sorted(exports_by_server[server], key=lambda item: item.path)),
        )
        for server in sorted(exports_by_server)
    )

    return StorageModel(
        exports=tuple(sorted(exports.values(), key=lambda item: item.id)),
        exports_by_server=exports_by_server_tuple,
        mounts=mounts,
        mounts_by_host=mounts_by_host_tuple,
        zfs_roots=tuple(sorted(zfs_roots_by_server.items())),
        zfs_arc_max_mib=tuple(
            sorted(
                (server.name, parse_size_mib(server.zfs_arc_max))
                for server in inventory.servers
                if server.zfs_arc_max is not None
            )
        ),
    )


def normalize_services(
    inventory: ServicesInventory,
    dns_model: DnsModel,
    storage_model: StorageModel | None = None,
    auth_inventory: AuthInventory | None = None,
) -> ServicesModel:
    services = [_apply_acme(service) for service in _effective_services(inventory)]
    services = _apply_auth_settings(services, auth_inventory)
    services = _apply_basic_auth_settings(services)
    known_hosts = {host.name for host in dns_model.hosts}

    unknown_hosts = sorted(
        {
            service.host
            for service in services
            if service.host not in known_hosts
        }
    )
    if unknown_hosts:
        formatted = ", ".join(unknown_hosts)
        raise ValueError(f"services reference unknown hosts: {formatted}")

    platform_by_host = {host.name: host.platform for host in dns_model.hosts}
    # A workload needs a deploy engine; an unmanaged host (no platform) can
    # be referenced by DNS and storage but cannot carry services (T-108).
    unmanaged_hosts = sorted(
        {
            service.host
            for service in services
            if platform_by_host[service.host] is None
        }
    )
    if unmanaged_hosts:
        formatted = ", ".join(unmanaged_hosts)
        raise ValueError(
            f"services target unmanaged hosts (no platform): {formatted}. "
            f"Set platform on the host record or move the services."
        )
    gpu_by_host ={host.name: host.nixos_gpu for host in dns_model.hosts}
    gpu_less = sorted(
        f"{service.id} (host {service.host})"
        for service in services
        if service.gpu and gpu_by_host[service.host] is None
    )
    if gpu_less:
        raise ValueError(
            f"services request a GPU on hosts without one: "
            f"{', '.join(gpu_less)}. Set nixos_gpu on the host record."
        )

    mount_index = validate_service_mount_refs(services, storage_model)

    egress = _resolve_egress_gateway(inventory, services, dns_model)

    service_records = tuple(
        ServiceRecord(
            id=service.id,
            name=service.name,
            host=service.host,
            stack=service.stack,
            programs=tuple(
                ServiceProgram(
                    name=program.name,
                    command=tuple(program.command or (program.name,)),
                )
                for program in service.programs
            ),
        )
        for service in sorted(services, key=lambda item: item.id)
    )

    traefik_routes = tuple(
        route
        for service in sorted(services, key=lambda item: item.id)
        for route in _normalize_traefik_routes(service, dns_model)
    )
    _validate_route_uniqueness(traefik_routes)
    _validate_acme_coverage(services, traefik_routes)
    auth_by_host = _normalize_auth(services, traefik_routes, dns_model, auth_inventory)

    compose_services = _alias_auth_portal(
        _stamp_auth_config(
            normalize_compose_services(inventory, services, mount_index, egress),
            auth_by_host,
        ),
        auth_by_host,
        services,
    )
    compose_files = normalize_compose_files(inventory, compose_services, egress)
    compose_data_dirs = normalize_compose_data_dirs(compose_services)

    # Compose is deliberately NOT partitioned by platform (T-087): the
    # container layer is platform-neutral; only the SUBSTRATE forks (Platform
    # Fork Boundary ADR).
    proxies = _validate_proxy_engines(services, traefik_routes)
    _validate_proxy_network_membership(services)

    traefik_routes_by_host: dict[str, tuple[TraefikRoute, ...]] = {
        host: tuple(route for route in traefik_routes if route.host == host)
        for host in proxies
    }

    tunnel_hosts = sorted(
        {service.host for service in compose_services if service.egress == "tunnel"}
    )
    tunnel_services_by_host = {
        host: tuple(
            sorted(
                service.name
                for service in compose_services
                if service.host == host and service.egress == "tunnel"
            )
        )
        for host in tunnel_hosts
    }

    return ServicesModel(
        services=service_records,
        traefik=traefik_routes,
        traefik_routes_by_host=traefik_routes_by_host,
        compose=compose_files,
        env_files=generated_env_files(compose_services),
        data_dirs=compose_data_dirs,
        secret_sources=secret_sources(services, egress),
        proxies=proxies,
        tunnel_services_by_host=tunnel_services_by_host,
        egress=egress,
        auth_by_host=auth_by_host,
    )


def _resolve_egress_gateway(
    inventory: ServicesInventory,
    services,
    dns_model: DnsModel,
) -> EgressGateway | None:
    """Resolve the egress gateway config when any service is tunneled. The
    gateway must be a known DNS host; its canonical IP becomes the split-DNS
    resolver address tunneled containers point at. Returns None when nothing is
    tunneled (no network/dns wiring needed)."""
    any_tunneled = any(
        resolve_egress(service, inventory.stacks) == "tunnel" for service in services
    )
    if not any_tunneled:
        return None

    # Presence of egress_gateway is guaranteed by ServicesInventory validation
    # whenever a service is tunneled.
    config = inventory.egress_gateway
    host = next(
        (host for host in dns_model.hosts if host.name == config.gateway), None
    )
    if host is None:
        raise ValueError(
            f"egress_gateway.gateway '{config.gateway}' is not a known host"
        )

    # The gateway's split resolver forwards managed zones to CoreDNS; resolve
    # the CoreDNS host's canonical address for that forward.
    coredns_host = next(
        (host for host in dns_model.hosts if host.name == "coredns"), None
    )
    if coredns_host is None:
        raise ValueError(
            "egress gateway split DNS needs a 'coredns' host in the DNS "
            "inventory to forward managed zones to"
        )

    return EgressGateway(
        network_name=config.network_name,
        gateway=config.gateway,
        gateway_address=host.ip,
        interface=config.interface,
        wireguard_secret=config.wireguard_secret,
        dns_upstream=config.dns_upstream,
        coredns_address=coredns_host.ip,
        zones=tuple(zone.name for zone in dns_model.zones),
        tunnel_subnet=config.tunnel_subnet,
        lan_subnets=tuple(config.lan_subnets),
        fwmark=config.fwmark,
        table=config.table,
    )


def _validate_proxy_network_membership(services) -> None:
    proxy_networks: dict[str, set[str]] = {
        service.host: set(service.compose.networks if service.compose else [])
        for service in services
        if service.proxy is not None
    }

    unreachable: list[str] = []
    for service in services:
        if service.route is None or service.route.host is None:
            continue
        if service.proxy is not None:
            continue
        host_networks = proxy_networks.get(service.host)
        if host_networks is None:
            continue
        service_networks = set(service.compose.networks if service.compose else [])
        if not service_networks & host_networks:
            unreachable.append(service.id)

    if unreachable:
        formatted = ", ".join(sorted(unreachable))
        raise ValueError(
            f"routed services share no network with their proxy: {formatted}"
        )


def _validate_proxy_engines(services, traefik_routes) -> dict[str, str]:
    proxies: dict[str, str] = {}
    for service in services:
        if service.proxy is None:
            continue
        if service.host in proxies:
            raise ValueError(
                f"host {service.host} declares more than one proxy service"
            )
        proxies[service.host] = service.proxy

    routed_hosts = {route.host for route in traefik_routes}
    missing = sorted(routed_hosts - proxies.keys())
    if missing:
        formatted = ", ".join(missing)
        raise ValueError(f"hosts have routes but no proxy service: {formatted}")

    return proxies


def _effective_services(inventory: ServicesInventory):
    return [_effective_service(inventory, service) for service in inventory.services]


def _effective_service(inventory: ServicesInventory, service):
    merged: dict = {}
    for preset_name in reversed(service.use):
        merged = _merge_dicts(merged, _resolved_preset(inventory, preset_name))

    local = service.model_dump(exclude_unset=True, exclude_none=True)
    local.pop("use", None)
    merged = _merge_dicts(merged, local)
    merged.setdefault("name", merged["id"])
    routes = merged.pop("routes", None)
    if routes:
        defaults = merged.pop("route", None) or {}
        merged["routes"] = [_merge_dicts(defaults, route) for route in routes]
        merged["route"] = merged["routes"][0]
    return service.__class__.model_validate(merged)


def _service_routes(service) -> list:
    if service.routes:
        return list(service.routes)
    if service.route is not None and service.route.host is not None:
        return [service.route]
    return []


def _resolved_preset(inventory: ServicesInventory, name: str) -> dict:
    preset = inventory.presets[name]
    return preset.model_dump(exclude_unset=True, exclude_none=True)


def _merge_dicts(base: dict, override: dict) -> dict:
    merged = dict(base)
    for key, value in override.items():
        if (
            key in merged
            and isinstance(merged[key], dict)
            and isinstance(value, dict)
        ):
            merged[key] = _merge_dicts(merged[key], value)
            continue
        merged[key] = value
    return merged


ACME_RESOLVER = "medusa"
ACME_STORAGE_DIR = "/etc/traefik/acme"


def _apply_acme(service):
    """Fold a proxy's ``acme`` block into its compose definition: resolver
    flags on the command line, a persistent storage mount, and the provider
    credentials as env-delivered secret settings."""
    acme = service.acme
    if acme is None:
        return service
    command = service.compose.command if service.compose else None
    if not isinstance(command, list):
        raise ValueError(
            f"service {service.id}: acme requires compose.command as a list"
        )
    prefix = f"--certificatesresolvers.{ACME_RESOLVER}.acme"
    args = [
        f"{prefix}.email={acme.email}",
        f"{prefix}.storage={ACME_STORAGE_DIR}/acme.json",
    ]
    if acme.ca_server is not None:
        args.append(f"{prefix}.caserver={acme.ca_server}")
    args += [
        f"{prefix}.dnschallenge=true",
        f"{prefix}.dnschallenge.provider={acme.dns_provider}",
        f"{prefix}.dnschallenge.resolvers={','.join(acme.resolvers)}",
    ]
    compose = service.compose.model_copy(
        update={
            "command": [*command, *args],
            "volumes": [*service.compose.volumes, f"./traefik/acme:{ACME_STORAGE_DIR}"],
        }
    )
    settings = dict(service.settings)
    for name, binding in acme.credentials.items():
        settings[name] = binding.model_copy(update={"delivery": "env"})
    return service.model_copy(update={"compose": compose, "settings": settings})


def _zone_of(name: str, zones: dict[str, DnsZone]) -> DnsZone | None:
    matches = [
        zone
        for zone in zones.values()
        if name == zone.name or name.endswith(f".{zone.name}")
    ]
    if not matches:
        return None
    return max(matches, key=lambda zone: len(zone.name))


def canonical_route_host(
    name: str, zones: dict[str, DnsZone]
) -> tuple[str, bool]:
    """Resolve a route hostname to the name it is served on and whether that
    name carries an ACME certificate: an alias zone (``redirect_to``) maps
    the label onto its target zone; a ``tls: acme`` zone answers https."""
    zone = _zone_of(name, zones)
    if zone is None:
        return name, False
    if zone.redirect_to is not None:
        label = name[: -len(zone.name) - 1]
        target = zones[zone.redirect_to]
        return f"{label}.{target.name}", True
    return name, zone.tls == "acme"


def _zone_slug(zone_name: str) -> str:
    return zone_name.replace(".", "-")


def _route_name(service, index: int, route) -> str:
    if index == 0:
        return route.name or service.name
    if route.name is None:
        raise ValueError(
            f"service {service.id}: routes after the first must define name"
        )
    return f"{service.name}-{route.name}"


def _basic_auth_middleware(route_name: str) -> str:
    return f"{route_name}-basic-auth"


def _basic_auth_setting_name(route_name: str) -> str:
    return "BASIC_AUTH_" + route_name.upper().replace("-", "_")


def _apply_basic_auth_settings(services):
    """Deliver each ``basic_auth`` route's users file to its host's proxy
    as a file setting, so the secret's recipient is the proxy host."""
    proxies = {service.host: service for service in services if service.proxy}
    added: dict[str, dict] = {}
    for service in services:
        for index, route in enumerate(_service_routes(service)):
            if not route.basic_auth:
                continue
            proxy = proxies.get(service.host)
            if proxy is None or proxy.proxy != "traefik":
                raise ValueError(
                    f"service {service.id}: basic_auth needs a traefik proxy on "
                    f"host {service.host}"
                )
            name = _basic_auth_setting_name(_route_name(service, index, route))
            added.setdefault(proxy.id, {})[name] = ServiceSettingInventory(
                secret=route.basic_auth, delivery="file"
            )
    return [
        service.model_copy(
            update={"settings": {**service.settings, **added[service.id]}}
        )
        if service.id in added
        else service
        for service in services
    ]


def _normalize_traefik_routes(service, dns_model: DnsModel) -> list[TraefikRoute]:
    zones = {zone.name: zone for zone in dns_model.zones}
    host_zones = {host.name: set(host.zones) for host in dns_model.hosts}
    routes: list[TraefikRoute] = []
    for index, route in enumerate(_service_routes(service)):
        if route.host is None:
            raise ValueError(
                f"service {service.id}: every routes entry must define host"
            )
        if route.port is None:
            raise ValueError(f"route service {service.id} must define port")
        name = _route_name(service, index, route)
        target_url = f"http://{service.name}:{route.port}"
        middlewares = tuple(route.middlewares or [])
        basic_auth_file = None
        if route.basic_auth:
            middlewares = (_basic_auth_middleware(name), *middlewares)
            basic_auth_file = _secret_container_path(_basic_auth_setting_name(name))
        canonical, acme = canonical_route_host(route.host, zones)
        for kind in ("auth", "basic_auth"):
            if getattr(route, kind) and (not acme or route.acme is False):
                raise ValueError(
                    f"service {service.id}: route {route.host} sets {kind} but is "
                    f"not served over https from a tls: acme zone"
                )
        if not acme or route.acme is False:
            routes.append(
                TraefikRoute(
                    name=name,
                    host=service.host,
                    rule=f"Host(`{route.host}`)",
                    entrypoints=tuple(route.entrypoints or ["web"]),
                    tls=False if route.tls is None else route.tls,
                    middlewares=middlewares,
                    target_url=target_url,
                )
            )
            continue
        alias_zone = _zone_of(route.host, zones)
        target_zone = _zone_of(canonical, zones)
        if target_zone.name not in host_zones.get(service.host, set()):
            raise ValueError(
                f"service {service.id}: route {route.host} maps to {canonical} "
                f"but host {service.host} is not in zone {target_zone.name}"
            )
        parent = canonical.split(".", 1)[1]
        routes.append(
            TraefikRoute(
                name=name,
                host=service.host,
                rule=f"Host(`{canonical}`)",
                entrypoints=("websecure",),
                tls=True,
                middlewares=middlewares,
                target_url=target_url,
                cert_resolver=ACME_RESOLVER,
                cert_main=f"*.{parent}",
                cert_sans=(parent,),
                auth_policy=_route_auth_policy(route),
                auth_bypass=tuple(route.auth_bypass or ()),
                basic_auth_file=basic_auth_file,
            )
        )
        routes.append(
            TraefikRoute(
                name=f"{name}-http",
                host=service.host,
                rule=f"Host(`{canonical}`)",
                entrypoints=("web",),
                tls=False,
                middlewares=(f"{name}-http-redirect",),
                target_url=target_url,
                redirect_host=canonical,
            )
        )
        if canonical == route.host:
            continue
        alias = f"{name}-{_zone_slug(alias_zone.name)}"
        routes.append(
            TraefikRoute(
                name=alias,
                host=service.host,
                rule=f"Host(`{route.host}`)",
                entrypoints=("web",),
                tls=False,
                middlewares=(f"{alias}-redirect",),
                target_url=target_url,
                redirect_host=canonical,
            )
        )
        if route.tls is True:
            routes.append(
                TraefikRoute(
                    name=f"{alias}-tls",
                    host=service.host,
                    rule=f"Host(`{route.host}`)",
                    entrypoints=("websecure",),
                    tls=True,
                    middlewares=middlewares,
                    target_url=target_url,
                )
            )
    return routes


AUTH_SECRET_SETTINGS = {
    "users": "AUTH_USERS",
    "session": "AUTH_SESSION",
    "storage": "AUTH_STORAGE",
    "jwt": "AUTH_JWT",
    "oidc_hmac": "AUTH_OIDC_HMAC",
    "oidc_key": "AUTH_OIDC_KEY",
}
AUTH_ENGINE_ENVIRONMENT = {"authelia": {"X_AUTHELIA_CONFIG_FILTERS": "template"}}
FORWARD_AUTH_PATH = "/api/authz/forward-auth"


def _route_auth_policy(route) -> str | None:
    if route.auth is None or route.auth is False:
        return None
    return "default" if route.auth is True else route.auth


def _secret_container_path(setting_name: str) -> str:
    return f"/run/secrets/{setting_name.lower().replace('_', '-')}"


def _oidc_setting_name(client_id: str) -> str:
    return "OIDC_CLIENT_" + client_id.upper().replace("-", "_")


def _oidc_client_id(service) -> str:
    return service.oidc.client_id or service.name


def resolve_auth_secrets(provider, auth_inventory: AuthInventory) -> dict[str, str]:
    """Per-host secret references for an auth service: its own
    ``auth_secrets`` over the fleet defaults, every key required."""
    own = provider.auth_secrets or AuthSecretsInventory()
    resolved = own.merged_over(auth_inventory.secrets)
    missing = sorted(key for key, value in resolved.items() if value is None)
    if missing:
        raise ValueError(
            f"auth service {provider.id}: no secret reference for "
            f"{', '.join(missing)} (set auth_secrets on the service or "
            f"secrets in inventory/auth.yaml)"
        )
    return resolved


def _apply_auth_settings(services, auth_inventory: AuthInventory | None):
    """Fold the fleet auth secrets and the host's OIDC client secrets onto
    each auth-role service as file-delivered settings, and set the engine's
    config-templating switch, so the rendered config reads secrets on the
    host."""
    providers = [service for service in services if service.auth is not None]
    if not providers:
        return services
    if auth_inventory is None:
        raise ValueError(
            f"service {providers[0].id} declares auth: {providers[0].auth} but "
            f"inventory/auth.yaml is missing"
        )
    by_host: dict[str, list] = {}
    for provider in providers:
        by_host.setdefault(provider.host, []).append(provider)
    crowded = {host: group for host, group in by_host.items() if len(group) > 1}
    if crowded:
        formatted = "; ".join(
            f"{host}: {', '.join(sorted(s.id for s in group))}"
            for host, group in sorted(crowded.items())
        )
        raise ValueError(f"hosts declare more than one auth service: {formatted}")
    updated = {}
    for provider in providers:
        settings = dict(provider.settings)
        for name, value in AUTH_ENGINE_ENVIRONMENT.get(provider.auth, {}).items():
            settings[name] = ServiceSettingInventory(value=value)
        for key, secret in resolve_auth_secrets(provider, auth_inventory).items():
            settings[AUTH_SECRET_SETTINGS[key]] = ServiceSettingInventory(
                secret=secret, delivery="file"
            )
        for service in services:
            if service.oidc is None or service.host != provider.host:
                continue
            settings[_oidc_setting_name(_oidc_client_id(service))] = (
                ServiceSettingInventory(secret=service.oidc.secret, delivery="file")
            )
        updated[provider.id] = provider.model_copy(update={"settings": settings})
    return [updated.get(service.id, service) for service in services]


def _normalize_auth(
    services,
    traefik_routes: tuple[TraefikRoute, ...],
    dns_model: DnsModel,
    auth_inventory: AuthInventory | None,
) -> dict[str, AuthModel]:
    providers = {
        service.host: service for service in services if service.auth is not None
    }
    protected = [route for route in traefik_routes if route.auth_policy is not None]
    clients = [service for service in services if service.oidc is not None]
    uncovered = sorted(
        {route.host for route in protected} | {s.host for s in clients}
    )
    uncovered = [host for host in uncovered if host not in providers]
    if uncovered:
        raise ValueError(
            f"hosts have protected routes or oidc clients but no service "
            f"declaring an auth role: {', '.join(uncovered)}"
        )
    if not providers:
        return {}
    assert auth_inventory is not None
    zones = {zone.name: zone for zone in dns_model.zones}
    models: dict[str, AuthModel] = {}
    for host, provider in sorted(providers.items()):
        own_routes = _service_routes(provider)
        if not own_routes:
            raise ValueError(f"auth service {provider.id} must declare a route")
        portal, acme = canonical_route_host(own_routes[0].host, zones)
        if not acme or own_routes[0].acme is False:
            raise ValueError(
                f"auth service {provider.id}: its route {own_routes[0].host} must "
                f"be served over https from a tls: acme zone"
            )
        cookie_domain = portal.split(".", 1)[1]
        url = f"https://{portal}"
        rules = [AuthRule(domain=portal, policy="bypass")]
        for route in protected:
            if route.host != host:
                continue
            domain = route.rule.removeprefix("Host(`").removesuffix("`)")
            if not domain.endswith(f".{cookie_domain}"):
                raise ValueError(
                    f"route {route.name} ({domain}) is outside the auth cookie "
                    f"domain {cookie_domain} of host {host}"
                )
            policy = (
                auth_inventory.default_policy
                if route.auth_policy == "default"
                else route.auth_policy
            )
            if route.auth_bypass:
                rules.append(
                    AuthRule(
                        domain=domain,
                        policy="bypass",
                        resources=tuple(
                            f"^{re.escape(prefix)}([/?].*)?$"
                            for prefix in route.auth_bypass
                        ),
                    )
                )
            rules.append(AuthRule(domain=domain, policy=policy))
        oidc_clients = []
        for service in sorted(clients, key=lambda item: item.id):
            if service.host != host:
                continue
            routes = _service_routes(service)
            if not routes:
                raise ValueError(
                    f"service {service.id} declares oidc but has no route"
                )
            app_host, app_acme = canonical_route_host(routes[0].host, zones)
            if not app_acme or routes[0].acme is False:
                raise ValueError(
                    f"service {service.id}: oidc requires its route to be served "
                    f"over https from a tls: acme zone"
                )
            client_id = _oidc_client_id(service)
            oidc_clients.append(
                OidcClient(
                    client_id=client_id,
                    name=service.oidc.name or service.name,
                    secret_file=_secret_container_path(_oidc_setting_name(client_id)),
                    redirect_uris=tuple(
                        f"https://{app_host}{path}" for path in service.oidc.redirect_paths
                    ),
                    scopes=tuple(service.oidc.scopes),
                    policy=service.oidc.policy or auth_inventory.default_policy,
                    token_auth=service.oidc.token_auth,
                )
            )
        client_ids = [client.client_id for client in oidc_clients]
        if len(set(client_ids)) != len(client_ids):
            raise ValueError(f"oidc client_id values must be unique on host {host}")
        models[host] = AuthModel(
            engine=provider.auth,
            host=host,
            stack=provider.stack,
            service=provider.name,
            port=own_routes[0].port,
            url=url,
            forward_auth_url=(
                f"http://{provider.name}:{own_routes[0].port}{FORWARD_AUTH_PATH}"
            ),
            cookie_domain=cookie_domain,
            display_name=auth_inventory.display_name,
            default_policy=auth_inventory.default_policy,
            session_inactivity=auth_inventory.session.inactivity,
            session_expiration=auth_inventory.session.expiration,
            session_remember_me=auth_inventory.session.remember_me,
            secret_files={
                key: _secret_container_path(name)
                for key, name in AUTH_SECRET_SETTINGS.items()
            },
            rules=tuple(rules),
            clients=tuple(oidc_clients),
        )
    return models


def _stamp_auth_config(compose_services, auth_by_host: dict[str, AuthModel]):
    """Label each auth service with a digest of its derived config so a
    config-only change recreates the container; the engine reads its file
    at startup, unlike the proxy's watched dynamic config."""
    stamped = []
    for service in compose_services:
        auth = auth_by_host.get(service.host)
        if auth is None or service.name != auth.service:
            stamped.append(service)
            continue
        digest = hashlib.sha256(auth.model_dump_json().encode()).hexdigest()[:16]
        stamped.append(
            service.model_copy(
                update={"labels": (*service.labels, f"medusa.auth-config={digest}")}
            )
        )
    return stamped


def _alias_auth_portal(compose_services, auth_by_host: dict[str, AuthModel], services):
    """Give each auth host's proxy a network alias for the portal name so
    OIDC clients reach the issuer over the shared network; a container's
    request to its own host's address is not DNATed by docker."""
    proxy_by_host = {s.host: s.name for s in services if s.proxy is not None}
    aliased = []
    for service in compose_services:
        auth = auth_by_host.get(service.host)
        if auth is None or service.name != proxy_by_host.get(service.host):
            aliased.append(service)
            continue
        portal = auth.url.removeprefix("https://")
        aliased.append(
            service.model_copy(
                update={"network_aliases": (*service.network_aliases, portal)}
            )
        )
    return aliased


def _validate_route_uniqueness(routes: tuple[TraefikRoute, ...]) -> None:
    seen_names: set[tuple[str, str]] = set()
    seen_bindings: set[tuple[str, str, str]] = set()
    for route in routes:
        key = (route.host, route.name)
        if key in seen_names:
            raise ValueError(
                f"host {route.host} has duplicate traefik router name {route.name}"
            )
        seen_names.add(key)
        for entrypoint in route.entrypoints:
            binding = (route.host, route.rule, entrypoint)
            if binding in seen_bindings:
                raise ValueError(
                    f"host {route.host} routes {route.rule} twice on "
                    f"entrypoint {entrypoint}"
                )
            seen_bindings.add(binding)


def _validate_acme_coverage(services, routes: tuple[TraefikRoute, ...]) -> None:
    acme_hosts = {service.host for service in services if service.acme is not None}
    missing = sorted(
        {route.host for route in routes if route.cert_resolver is not None}
        - acme_hosts
    )
    if missing:
        formatted = ", ".join(missing)
        raise ValueError(
            f"hosts have routes in a tls: acme zone but their proxy declares "
            f"no acme block: {formatted}"
        )


def normalize_homepage(
    services_inventory: ServicesInventory,
    homepage_inventory: HomepageInventory,
    dns_model: DnsModel,
) -> HomepageModel:
    known_hosts = {host.name for host in dns_model.hosts}
    zones = {zone.name: zone for zone in dns_model.zones}

    unknown = sorted(
        host.name
        for host in homepage_inventory.hosts
        if host.name not in known_hosts
    )
    if unknown:
        formatted = ", ".join(unknown)
        raise ValueError(f"homepage references unknown hosts: {formatted}")

    titles = {
        host.name: host.title or host.name
        for host in homepage_inventory.hosts
    }

    effective_services = _effective_services(services_inventory)

    cards_by_host: dict[str, list[tuple[int, str, HomepageCard]]] = {}
    for service in effective_services:
        if service.homepage is None:
            continue

        card = _build_homepage_card(service, zones)
        order = service.homepage.order if service.homepage.order is not None else 0
        cards_by_host.setdefault(service.host, []).append((order, card.name, card))

    # Host-scoped (ADR, Inventory Modeling): an instance lists only its own
    # host's cards.
    groups_by_host = {
        host: (
            HomepageGroup(
                host=host,
                title=titles.get(host, host),
                cards=tuple(
                    card for _, _, card in sorted(
                        cards, key=lambda item: (item[0], item[1])
                    )
                ),
            ),
        )
        for host, cards in sorted(cards_by_host.items())
    }

    return HomepageModel(
        hosts=_platform_hosts_from_inventory(effective_services, {"homepage"}),
        groups_by_host=groups_by_host,
        settings=homepage_inventory.settings,
        bookmarks=(
            tuple(homepage_inventory.bookmarks)
            if homepage_inventory.bookmarks is not None
            else None
        ),
        widgets=(
            tuple(homepage_inventory.widgets)
            if homepage_inventory.widgets is not None
            else None
        ),
    )


def _build_homepage_card(service, zones: dict[str, DnsZone]) -> HomepageCard:
    entry = service.homepage
    dumped = entry.model_dump(exclude_none=True)
    dumped.pop("order", None)
    name = dumped.pop("name", None) or service.name

    href = dumped.pop("href", None)
    if href is None:
        if service.route is not None and service.route.host is not None:
            # Follow the route's TLS setting; an http-only route (tls falsey,
            # the default) must not produce an https:// tile that dead-links.
            host, acme = canonical_route_host(service.route.host, zones)
            if service.route.acme is False:
                host, acme = service.route.host, False
            scheme = "https" if acme or service.route.tls else "http"
            href = f"{scheme}://{host}"
        else:
            raise ValueError(
                f"service {service.id} homepage entry requires href or route.host"
            )

    description = dumped.pop("description", None)
    icon = dumped.pop("icon", None)

    fields: list[tuple[str, object]] = [("href", href)]
    if description is not None:
        fields.append(("description", description))
    if icon is not None:
        fields.append(("icon", icon))
    for key in sorted(dumped):
        fields.append((key, dumped[key]))

    return HomepageCard(name=name, fields=tuple(fields))


def normalize_monitoring(
    services_inventory: ServicesInventory,
    dormant_hosts: frozenset[str] = frozenset(),
    dns_model: DnsModel | None = None,
) -> MonitoringModel:
    effective_services = _effective_services(services_inventory)
    targets: list[MonitoringTarget] = []
    for service in effective_services:
        if service.monitoring is None:
            continue
        # Dormancy is the acknowledgment (T-091): never alert "down" on it.
        if service.host in dormant_hosts:
            continue

        spec = service.monitoring
        job = spec.job or service.name
        auto_labels = {
            "service": service.name,
            "host": service.host,
        }
        if service.stack is not None:
            auto_labels["stack"] = service.stack
        merged_labels = {**auto_labels, **spec.labels}

        targets.append(
            MonitoringTarget(
                job=job,
                target=f"{service.name}:{spec.port}",
                metrics_path=spec.path,
                labels=tuple(
                    (key, merged_labels[key]) for key in sorted(merged_labels)
                ),
            )
        )

    # Host metrics scrape by IP so the scrape set survives a DNS outage.
    if dns_model is not None:
        for host in (
            *dns_model.hosts_by_platform("nixos"),
            *dns_model.hosts_by_platform("darwin"),
        ):
            if host.is_dormant:
                continue
            targets.append(
                MonitoringTarget(
                    job="node",
                    target=f"{host.ip}:{NODE_EXPORTER_PORT}",
                    metrics_path="/metrics",
                    labels=(("host", host.name),),
                )
            )

    targets.sort(key=lambda item: (item.job, item.target))
    jobs: list[MonitoringJob] = []
    for target in targets:
        if jobs and jobs[-1].job == target.job:
            if jobs[-1].metrics_path != target.metrics_path:
                raise ValueError(
                    f"monitoring job '{target.job}' is declared with two "
                    f"metrics paths ('{jobs[-1].metrics_path}' and "
                    f"'{target.metrics_path}'); one job scrapes one path"
                )
            jobs[-1] = jobs[-1].model_copy(
                update={"targets": jobs[-1].targets + (target,)}
            )
        else:
            jobs.append(
                MonitoringJob(
                    job=target.job,
                    metrics_path=target.metrics_path,
                    targets=(target,),
                )
            )

    grafana_hosts = set(
        _platform_hosts_from_inventory(effective_services, {"grafana"})
    )
    prometheus_hosts = set(
        _platform_hosts_from_inventory(effective_services, {"prometheus"})
    )
    return MonitoringModel(
        hosts=_platform_hosts_from_inventory(
            effective_services, {"grafana", "prometheus"}
        ),
        targets=tuple(targets),
        jobs=tuple(jobs),
        datasource_hosts=tuple(sorted(grafana_hosts & prometheus_hosts)),
    )


def normalize_coredns(
    dns_model: DnsModel,
    services_model: ServicesModel,
) -> CorednsModel:
    upstreams = tuple(
        dict.fromkeys(
            upstream for zone in dns_model.zones for upstream in zone.upstreams
        )
    )

    # Forward transport is a property of the single rendered `.` block,
    # not of each zone. Schema lives on zones because that's where the
    # upstream list lives. Collapse the set across zones that actually
    # contribute upstreams; reject divergent configurations rather than
    # silently picking one.
    forwarder_configs = {
        (zone.forwarder_mode, zone.forwarder_tls_servername)
        for zone in dns_model.zones
        if zone.upstreams
    }
    if len(forwarder_configs) > 1:
        descriptions = sorted(
            f"({mode}, servername={servername!r})"
            for mode, servername in forwarder_configs
        )
        raise ValueError(
            "zones with upstreams disagree on forwarder configuration: "
            + ", ".join(descriptions)
            + ". Pick one (forwarder_mode + forwarder_tls_servername) "
            "across every zone that declares upstreams."
        )
    if forwarder_configs:
        forwarder_mode, forwarder_tls_servername = forwarder_configs.pop()
    else:
        forwarder_mode, forwarder_tls_servername = "udp", None
    plaintext_domains = tuple(
        sorted(
            {
                domain
                for zone in dns_model.zones
                if zone.upstreams
                for domain in zone.plaintext_domains
            }
        )
    )

    host_zones = {host.name: host.zones for host in dns_model.hosts}
    # A host gets a wildcard rewrite block if it runs a Medusa-managed proxy
    # (Host-header routing needs it) OR it explicitly opted in via wildcard:
    # true (e.g. a host running its own unmanaged reverse proxy).
    proxy_hosts = set(services_model.proxies.keys())
    wildcard_hosts = {host.name for host in dns_model.hosts if host.wildcard}
    rewrite_hosts = (proxy_hosts | wildcard_hosts) & host_zones.keys()
    rewrite_zones = tuple(
        f"{host_name}.{zone}"
        for host_name in sorted(rewrite_hosts)
        for zone in host_zones[host_name]
    )
    return CorednsModel(
        dns=dns_model,
        upstreams=upstreams,
        rewrite_zones=rewrite_zones,
        forwarder_mode=forwarder_mode,
        forwarder_tls_servername=forwarder_tls_servername,
        plaintext_domains=plaintext_domains,
    )


def _platform_hosts(
    services_model: ServicesModel,
    service_names: set[str],
) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                service.host
                for compose in services_model.compose
                for service in compose.services
                if service.name in service_names
            }
        )
    )


def _platform_hosts_from_inventory(
    effective_services,
    service_names: set[str],
) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                service.host
                for service in effective_services
                if service.compose is not None and service.name in service_names
            }
        )
    )


INSTALLER_ISO_NAME = "medusa-installer.iso"


def normalize_libvirt(inventory: DnsInventory) -> LibvirtModel:
    """Build the libvirt domains for hosts that declare ``vm`` on a libvirt
    node, sorted by node then name (T-128)."""
    nodes = {host.name: host.hypervisor for host in inventory.hosts}
    domains: list[LibvirtDomain] = []
    for host in inventory.hosts:
        if host.vm is None:
            continue
        node = nodes[host.vm.node]
        if node is None or node.kind != "libvirt":
            continue
        digest = hashlib.sha256(host.name.encode()).hexdigest()
        domains.append(
            LibvirtDomain(
                name=host.name,
                node=host.vm.node,
                memory_mib=parse_size_mib(host.vm.memory),
                vcpus=host.vm.cores,
                disk_path=f"{node.storage}/{host.name}.qcow2",
                disk_size_mib=parse_size_mib(host.vm.disk),
                installer_iso=f"{node.storage}/{INSTALLER_ISO_NAME}",
                bridge=node.bridge,
                # 52:54:00 is the QEMU/KVM locally administered prefix.
                mac=f"52:54:00:{digest[0:2]}:{digest[2:4]}:{digest[4:6]}",
                passthrough=tuple(
                    PciDevice(
                        address=address,
                        domain=f"0x{address[0:4]}",
                        bus=f"0x{address[5:7]}",
                        slot=f"0x{address[8:10]}",
                        function=f"0x{address[11]}",
                    )
                    for address in host.vm.passthrough
                ),
            )
        )
    return LibvirtModel(
        domains=tuple(sorted(domains, key=lambda domain: (domain.node, domain.name)))
    )
