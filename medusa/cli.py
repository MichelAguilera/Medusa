import difflib
import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import typer
from pydantic import ValidationError

from medusa.diagnostics import (
    Diagnostic,
    Severity,
    diagnostic_errors,
    diagnostic_warnings,
    darwin_flake_lock_diagnostics,
    flake_lock_diagnostics,
    service_diagnostics,
    sops_recipient_diagnostics,
    storage_diagnostics,
)
from medusa.contract import CONTRACT_VERSION
from medusa.generated import stale_files, write_generated
from medusa.inventory.auth import AuthInventory, parse_auth_inventory
from medusa.inventory.dns import parse_dns_inventory
from medusa.inventory.dns_edit import (
    HostFields,
    add_host,
    clear_bootstrap_ip,
    find_host_index,
    list_hosts,
    list_managed_hosts,
    load_dns_doc,
    remove_host,
    save_dns_doc,
    serialize_dns_doc,
)
from medusa.inventory.homepage import parse_homepage_inventory
from medusa.inventory.loader import load_optional_yaml, load_yaml
from medusa.inventory.native import MODEL_FILE_TYPES, parse_native_inventory
from medusa.inventory.secrets import parse_secrets_inventory
from medusa.inventory.services import ServicesInventory, parse_services_inventory
from medusa.inventory.services_edit import (
    load_services_doc,
    remove_host_services,
    save_services_doc,
    serialize_services_doc,
)
from medusa.inventory.storage import parse_storage_inventory
from medusa.inventory.storage_edit import (
    load_storage_doc,
    remove_host_exports,
    remove_host_from_mounts,
    remove_mounts_by_export,
    save_storage_doc,
    serialize_storage_doc,
)
from medusa.model.coredns import CorednsModel
from medusa.model.dns import DnsModel
from medusa.model.darwin import DarwinModel
from medusa.model.homepage import HomepageModel
from medusa.model.hosts import ManagedHostsModel
from medusa.model.monitoring import MonitoringModel
from medusa.model.native import NativeModel
from medusa.model.libvirt import LibvirtModel
from medusa.model.nixos import NixosModel
from medusa.model.normalize import (
    normalize_managed_hosts,
    normalize_coredns,
    normalize_darwin,
    normalize_dns,
    normalize_homepage,
    resolve_auth_secrets,
    normalize_monitoring,
    normalize_native,
    normalize_libvirt,
    normalize_nixos,
    normalize_services,
    normalize_sops,
    normalize_storage,
    validate_dormant_dependencies,
)
from medusa.model.services import ServicesModel
from medusa.model.sops import SopsConfigModel
from medusa.model.storage import StorageModel
from medusa.paths import ProjectPaths
from medusa.render.auth import render_auth
from medusa.render.caddy import render_caddy
from medusa.render.egress import render_egress
from medusa.render.coredns import render_coredns
from medusa.render.darwin import render_darwin, stage_darwin_configs
from medusa.render.docs import render_docs
from medusa.render.homepage import render_homepage
from medusa.render.libvirt import render_libvirt
from medusa.render.monitoring import render_monitoring
from medusa.render.nginx import render_nginx
from medusa.render.nixos import render_nixos, stage_nixos_configs
from medusa.render.secrets import render_secrets_manifest
from medusa.render.sops import render_sops_config
from medusa.render.storage import render_storage_manifest
from medusa.render.traefik import render_traefik

app = typer.Typer(no_args_is_help=True, rich_markup_mode="rich")

_PIPELINE_PANEL = "Pipeline"
_INVENTORY_PANEL = "Inventory"
ROOT_OPTION = typer.Option(None, help="Project root. Defaults to cwd.")
WARNINGS_OPTION = typer.Option(
    True,
    "--warnings/--no-warnings",
    help="Show non-fatal validation warnings.",
)
JSON_OPTION = typer.Option(
    False,
    "--json",
    help="Emit the versioned JSON contract payload instead of text (T-099).",
)


def _emit_json(payload: dict[str, Any]) -> None:
    typer.echo(json.dumps({"contract": CONTRACT_VERSION, **payload}))


def _json_diagnostics(collected: list) -> list[dict[str, str]]:
    return [
        {"severity": diagnostic.severity.value, "message": diagnostic.message}
        for diagnostic in collected
    ]

DiagnosticHandler = Callable[[tuple[Diagnostic, ...]], None]


@dataclass(frozen=True)
class _Inventory:
    paths: ProjectPaths
    dns_model: DnsModel
    storage_model: StorageModel
    services_inventory: ServicesInventory
    services_model: ServicesModel
    homepage_model: HomepageModel
    monitoring_model: MonitoringModel
    coredns_model: CorednsModel
    managed_hosts_model: ManagedHostsModel
    native_model: NativeModel
    nixos_model: NixosModel
    darwin_model: DarwinModel
    libvirt_model: LibvirtModel
    sops_model: SopsConfigModel


def _env_path(name: str) -> Path | None:
    value = os.environ.get(name)
    return Path(value).expanduser().resolve() if value else None


def _paths(root: Path | None) -> ProjectPaths:
    return ProjectPaths(
        root=(root or Path.cwd()).resolve(),
        inventory_dir_override=_env_path("MEDUSA_INVENTORY_DIR"),
        templates_dir_override=_env_path("MEDUSA_TEMPLATES_DIR"),
        generated_dir_override=_env_path("MEDUSA_GENERATED_DIR"),
        secrets_dir_override=_env_path("MEDUSA_SECRETS_DIR"),
    )


def _load_all(
    paths: ProjectPaths,
    *,
    on_diagnostics: DiagnosticHandler = lambda _: None,
    use_flake_lock: bool = True,
    require_secret_sources: bool = True,
) -> _Inventory:
    dns_inventory = parse_dns_inventory(load_yaml(paths.dns_inventory))
    dns_model = normalize_dns(dns_inventory)
    storage_inventory = parse_storage_inventory(
        load_optional_yaml(paths.storage_inventory)
    )
    storage_model = normalize_storage(storage_inventory, dns_model)

    services_inventory = parse_services_inventory(load_yaml(paths.services_inventory))
    auth_inventory = parse_auth_inventory(load_optional_yaml(paths.auth_inventory))
    if require_secret_sources:
        _validate_secret_sources(services_inventory, paths, auth_inventory)

    diagnostics = service_diagnostics(services_inventory) + storage_diagnostics(
        storage_inventory
    )
    on_diagnostics(diagnostics)
    _fail_on_diagnostic_errors(diagnostics)

    services_model = normalize_services(
        services_inventory, dns_model, storage_model, auth_inventory
    )
    homepage_model = normalize_homepage(
        services_inventory,
        parse_homepage_inventory(load_optional_yaml(paths.homepage_inventory)),
        dns_model,
    )
    validate_dormant_dependencies(dns_model, storage_model, services_model)
    monitoring_model = normalize_monitoring(
        services_inventory,
        dormant_hosts=frozenset(
            host.name for host in dns_model.hosts if host.is_dormant
        ),
        dns_model=dns_model,
    )
    coredns_model = normalize_coredns(dns_model, services_model)
    managed_hosts_model = normalize_managed_hosts(dns_model)
    native_model = normalize_native(
        parse_native_inventory(load_optional_yaml(paths.native_inventory)),
        dns_model,
        storage_model,
    )
    nixos_model = normalize_nixos(
        dns_model,
        storage_model,
        services_model,
        native_model,
        _load_disko_sources(dns_model, paths),
        _load_nixos_secret_ciphertexts(
            dns_model,
            services_model,
            paths,
            placeholder_missing=not require_secret_sources,
        ),
        homepage_model=homepage_model,
        monitoring_model=monitoring_model,
        managed_hosts_model=managed_hosts_model,
        flake_lock=_load_flake_lock(paths) if use_flake_lock else None,
    )
    darwin_model = normalize_darwin(
        dns_model,
        _load_darwin_extra_sources(dns_model, paths),
        flake_lock=_load_darwin_flake_lock(paths) if use_flake_lock else None,
        native_model=native_model,
        services_model=services_model,
        homepage_model=homepage_model,
        monitoring_model=monitoring_model,
        secret_ciphertexts=_load_nixos_secret_ciphertexts(
            dns_model,
            services_model,
            paths,
            placeholder_missing=not require_secret_sources,
        ),
        model_requirements=_load_darwin_model_requirements(paths),
        model_files=_load_darwin_model_files(paths),
    )
    if use_flake_lock:
        on_diagnostics(flake_lock_diagnostics(nixos_model))
        on_diagnostics(darwin_flake_lock_diagnostics(darwin_model))
    sops_model = normalize_sops(
        dns_model,
        services_model,
        parse_secrets_inventory(load_optional_yaml(paths.secrets_inventory)),
    )
    # Surface secret-referencing hosts that have no age_recipient yet: under
    # host-side decryption they cannot decrypt their own secrets until their
    # key is harvested (T-080). Warning-only.
    on_diagnostics(sops_recipient_diagnostics(dns_model, services_model))

    return _Inventory(
        paths=paths,
        dns_model=dns_model,
        storage_model=storage_model,
        services_inventory=services_inventory,
        services_model=services_model,
        homepage_model=homepage_model,
        monitoring_model=monitoring_model,
        coredns_model=coredns_model,
        managed_hosts_model=managed_hosts_model,
        native_model=native_model,
        nixos_model=nixos_model,
        darwin_model=darwin_model,
        libvirt_model=normalize_libvirt(dns_inventory),
        sops_model=sops_model,
    )


def _load_flake_lock(paths: ProjectPaths) -> str | None:
    """Read the operator-committed lock (``inventory/nixos/flake.lock``) that
    pins the generated flake's inputs; None when the inventory has none."""
    path = paths.inventory_dir / "nixos" / "flake.lock"
    return path.read_text(encoding="utf-8") if path.is_file() else None


def _load_darwin_flake_lock(paths: ProjectPaths) -> str | None:
    path = paths.inventory_dir / "darwin" / "flake.lock"
    return path.read_text(encoding="utf-8") if path.is_file() else None


def _load_darwin_model_requirements(paths: ProjectPaths) -> dict[str, str]:
    directory = paths.inventory_dir / "darwin" / "models"
    if not directory.is_dir():
        return {}
    return {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(directory.glob("*.txt"))
    }


def _load_darwin_model_files(paths: ProjectPaths) -> dict[str, bytes]:
    directory = paths.inventory_dir / "darwin" / "models"
    if not directory.is_dir():
        return {}
    return {
        path.relative_to(directory).as_posix(): path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file() and path.suffix in MODEL_FILE_TYPES
    }


def _load_darwin_extra_sources(
    dns_model: DnsModel, paths: ProjectPaths
) -> dict[str, str]:
    """Each darwin host's optional escape-hatch module,
    ``inventory/darwin/<host>.nix``, carried verbatim (T-133)."""
    sources: dict[str, str] = {}
    for host in dns_model.hosts_by_platform("darwin"):
        path = paths.inventory_dir / "darwin" / f"{host.name}.nix"
        if path.is_file():
            sources[host.name] = path.read_text(encoding="utf-8")
    return sources


def _load_disko_sources(
    dns_model: DnsModel, paths: ProjectPaths
) -> dict[str, str]:
    """Read each disko-opted nixos host's operator-authored layout from the
    inventory tree (``inventory/nixos/disko/<host>.nix``). Disk layout is
    operator/host config, so it lives beside the rest of the inventory, not in
    the medusa templates repo. Missing files are left out; normalize_nixos turns
    that into a clear diagnostic. See T-078."""
    sources: dict[str, str] = {}
    disko_dir = paths.inventory_dir / "nixos" / "disko"
    for host in dns_model.hosts_by_platform("nixos"):
        if not host.nixos_disko:
            continue
        path = disko_dir / f"{host.name}.nix"
        if path.is_file():
            sources[host.name] = path.read_text(encoding="utf-8")
    return sources


def _load_nixos_secret_ciphertexts(
    dns_model: DnsModel,
    services_model: ServicesModel,
    paths: ProjectPaths,
    placeholder_missing: bool = False,
) -> dict[str, str]:
    """Read the encrypted SOPS sources referenced by NixOS hosts' services,
    verbatim, for staging into the flake tree (T-087). Ciphertext only -- the
    render never sees plaintext (Secrets ADR); decryption happens on the host
    (the medusa-secrets unit, the T-080 seam). Missing files are left out;
    normalize_nixos turns that into a clear diagnostic -- unless
    ``placeholder_missing`` stands an empty ciphertext in, for the one caller
    that must load before a secret exists (``sops-config``)."""
    nixos_names = {
        host.name
        for host in dns_model.hosts
        if host.platform in ("nixos", "darwin")
    }
    ciphertexts: dict[str, str] = {}
    for source in services_model.secret_sources:
        if source.host not in nixos_names or source.source in ciphertexts:
            continue
        # `source` is always "secrets/<ref>.sops.yaml" (settings.py); on disk
        # the file is secrets_dir/<ref>.sops.yaml -- the two differ when
        # MEDUSA_SECRETS_DIR overrides the default root/secrets location.
        path = paths.secrets_dir / source.source.removeprefix("secrets/")
        if path.is_file():
            ciphertexts[source.source] = path.read_text(encoding="utf-8")
        elif placeholder_missing:
            ciphertexts[source.source] = ""
    return ciphertexts


def _validate_secret_sources(
    inventory: ServicesInventory,
    paths: ProjectPaths,
    auth_inventory: AuthInventory | None = None,
) -> None:
    sources = _secret_sources(inventory, paths)
    if auth_inventory is not None:
        for service in inventory.services:
            if service.auth is None:
                continue
            sources |= {
                paths.secrets_dir / f"{ref}.sops.yaml"
                for ref in resolve_auth_secrets(service, auth_inventory).values()
            }
    missing = sorted(source for source in sources if not source.exists())
    if missing:
        formatted = ", ".join(
            str(path.relative_to(paths.secrets_dir.parent)) for path in missing
        )
        raise ValueError(f"secret sources are missing: {formatted}")


def _secret_sources(inventory: ServicesInventory, paths: ProjectPaths) -> set[Path]:
    return {
        paths.secrets_dir / f"{setting.secret}.sops.yaml"
        for service in inventory.services
        for setting in [
            *service.settings.values(),
            *(service.acme.credentials.values() if service.acme else []),
            *([service.oidc] if service.oidc else []),
        ]
        if setting.secret is not None
    }


def _render(loaded: _Inventory) -> dict[Path, str]:
    paths = loaded.paths
    services_model = loaded.services_model
    templates_dir = paths.templates_dir
    generated_dir = paths.generated_dir

    files = {
        **render_coredns(loaded.coredns_model, templates_dir, generated_dir),
        **render_homepage(loaded.homepage_model, templates_dir, generated_dir),
        **render_traefik(services_model, templates_dir, generated_dir),
        **render_auth(services_model, templates_dir, generated_dir),
        **render_caddy(services_model, templates_dir, generated_dir),
        **render_nginx(services_model, templates_dir, generated_dir),
        **render_egress(services_model, templates_dir, generated_dir),
        **render_monitoring(loaded.monitoring_model, templates_dir, generated_dir),
        **render_secrets_manifest(services_model, templates_dir, generated_dir),
        **render_sops_config(loaded.sops_model, templates_dir, generated_dir),
        **render_storage_manifest(loaded.storage_model, templates_dir, generated_dir),
        **render_nixos(loaded.nixos_model, templates_dir, generated_dir),
        **render_darwin(loaded.darwin_model, templates_dir, generated_dir),
        **render_libvirt(loaded.libvirt_model, templates_dir, generated_dir),
        **render_docs(
            loaded.dns_model,
            services_model,
            loaded.storage_model,
            templates_dir,
            generated_dir,
        ),
    }
    # Copy the per-host traefik/homepage/monitoring artifacts into the NixOS
    # staging trees from the entries above (T-087 config-staging slice).
    stage_nixos_configs(files, loaded.nixos_model, generated_dir)
    stage_darwin_configs(files, loaded.darwin_model, generated_dir)
    return files


def _diagnostic_handler(show_warnings: bool) -> DiagnosticHandler:
    if not show_warnings:
        return lambda _: None
    return _print_diagnostic_warnings


def _fail(message: str) -> None:
    _echo_status("FAILURE", "red", message, err=True)
    raise typer.Exit(1)


def _succeed(message: str) -> None:
    _echo_status("SUCCESS", "green", message)


def _colorize_diff(diff: str) -> str:
    """Apply git-style ANSI colors to a unified diff. Honours ``NO_COLOR``
    by passing through unchanged (click.style respects the env var)."""
    import os
    if os.environ.get("NO_COLOR"):
        return diff
    lines: list[str] = []
    for raw in diff.splitlines(keepends=True):
        line = raw.rstrip("\n")
        nl = "\n" if raw.endswith("\n") else ""
        if line.startswith("+++") or line.startswith("---"):
            lines.append(typer.style(line, bold=True) + nl)
        elif line.startswith("@@"):
            lines.append(typer.style(line, fg="cyan") + nl)
        elif line.startswith("+"):
            lines.append(typer.style(line, fg="green") + nl)
        elif line.startswith("-"):
            lines.append(typer.style(line, fg="red") + nl)
        else:
            lines.append(raw)
    return "".join(lines)


def _echo_status(
    label: str,
    color: str,
    message: str,
    *,
    err: bool = False,
) -> None:
    formatted = (
        typer.style(label, fg=color, bold=True)
        + typer.style("  ", fg=color)
        + message
    )
    typer.echo(formatted, err=err, color=True)


def _fail_on_diagnostic_errors(diagnostics: tuple[Diagnostic, ...]) -> None:
    errors = diagnostic_errors(diagnostics)
    if errors:
        raise ValueError(_format_diagnostics(errors))


def _print_diagnostic_warnings(diagnostics: tuple[Diagnostic, ...]) -> None:
    warnings = diagnostic_warnings(diagnostics)
    if warnings:
        typer.echo(_format_diagnostics(warnings), err=True, color=True)


def _format_diagnostics(diagnostics: tuple[Diagnostic, ...]) -> str:
    return "\n".join(_format_diagnostic(diagnostic) for diagnostic in diagnostics)


def _format_diagnostic(diagnostic: Diagnostic) -> str:
    color = "red" if diagnostic.severity == Severity.ERROR else "yellow"
    label = diagnostic.severity.value.upper()
    return (
        typer.style(label, fg=color, bold=True)
        + typer.style("  ", fg=color)
        + diagnostic.message
    )


@app.command("contract-version", rich_help_panel=_PIPELINE_PANEL)
def contract_version() -> None:
    """Print the JSON contract version medusactl probes once per run (T-099)."""
    _emit_json({})


@app.command(rich_help_panel=_PIPELINE_PANEL)
def validate(
    root: Path | None = ROOT_OPTION,
    warnings: bool = WARNINGS_OPTION,
    json_output: bool = JSON_OPTION,
) -> None:
    """Validate inventory files."""
    paths = _paths(root)
    collected: list = []
    handler = collected.extend if json_output else _diagnostic_handler(warnings)
    try:
        _load_all(paths, on_diagnostics=handler)
    except (ValidationError, ValueError, NotImplementedError) as error:
        if json_output:
            _emit_json({"ok": False, "error": str(error)})
            raise typer.Exit(code=1)
        _fail(str(error))

    if json_output:
        _emit_json({"ok": True, "diagnostics": _json_diagnostics(collected)})
        return
    _succeed("Inventory is valid.")


@app.command(rich_help_panel=_PIPELINE_PANEL)
def render(
    root: Path | None = ROOT_OPTION,
    warnings: bool = WARNINGS_OPTION,
    json_output: bool = JSON_OPTION,
) -> None:
    """Render generated artifacts."""
    paths = _paths(root)
    collected: list = []
    handler = collected.extend if json_output else _diagnostic_handler(warnings)
    try:
        loaded = _load_all(paths, on_diagnostics=handler)
        files = _render(loaded)
        write_generated(files, paths.generated_dir)
    except (ValidationError, ValueError, NotImplementedError) as error:
        if json_output:
            _emit_json({"ok": False, "error": str(error)})
            raise typer.Exit(code=1)
        _fail(str(error))

    if json_output:
        _emit_json(
            {
                "ok": True,
                "rendered": len(files),
                "diagnostics": _json_diagnostics(collected),
            }
        )
        return
    _succeed(f"Rendered {len(files)} file(s).")


def _stale_display(path: Path, root: Path) -> str:
    # generated_dir may live outside root (MEDUSA_GENERATED_DIR)
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


@app.command(rich_help_panel=_PIPELINE_PANEL)
def check(
    root: Path | None = ROOT_OPTION,
    warnings: bool = WARNINGS_OPTION,
    json_output: bool = JSON_OPTION,
) -> None:
    """Fail if generated artifacts are stale."""
    paths = _paths(root)
    collected: list = []
    handler = collected.extend if json_output else _diagnostic_handler(warnings)
    try:
        loaded = _load_all(paths, on_diagnostics=handler)
        files = _render(loaded)
    except (ValidationError, ValueError, NotImplementedError) as error:
        if json_output:
            _emit_json({"ok": False, "error": str(error)})
            raise typer.Exit(code=1)
        _fail(str(error))

    stale = stale_files(files, paths.generated_dir)
    if json_output:
        _emit_json(
            {
                "ok": not stale,
                "stale": [_stale_display(path, paths.root) for path in stale],
                "diagnostics": _json_diagnostics(collected),
            }
        )
        if stale:
            raise typer.Exit(code=1)
        return
    if stale:
        formatted = "\n".join(
            f"- {_stale_display(path, paths.root)}" for path in stale
        )
        _fail(f"Generated files are stale:\n{formatted}")

    _succeed("Generated files are up to date.")


@app.command("nixos-deploy-plan", rich_help_panel=_PIPELINE_PANEL)
def nixos_deploy_plan(
    root: Path | None = ROOT_OPTION,
    json_output: bool = JSON_OPTION,
) -> None:
    """Emit the per-host NixOS deploy plan consumed by `medusactl deploy`.

    One tab-separated ``<host>\\t<user@endpoint>\\t<critical|optional>`` line per
    NixOS host that has a
    managed SSH endpoint; the flake attribute is the host name (so the apply is
    ``nixos-rebuild switch --flake <generated>/nixos#<host> --target-host
    <user@endpoint>``). The controller host emits ``<host>\\tlocal`` FIRST --
    the seat switches itself locally (it cannot --target-host itself, T-099)
    and takes the slot controller-apply held, before the fleet reconcile.
    Hosts with no deploy_user are warned to stderr and skipped. Prints
    nothing (exit 0) when the fleet has no NixOS hosts. medusactl composes
    the invocation from these lines. See T-075.
    """
    paths = _paths(root)
    try:
        loaded = _load_all(paths, on_diagnostics=lambda _: None)
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(str(error))

    hosts = sorted(
        loaded.nixos_model.hosts, key=lambda host: host.controller is None
    )
    plan: list[dict[str, str | bool]] = []
    skipped: list[dict[str, str]] = []
    for host in hosts:
        if host.dormant:
            skipped.append({"name": host.name, "reason": "dormant"})
            continue
        if host.controller is not None:
            plan.append(
                {"name": host.name, "target": "local", "critical": host.critical}
            )
            continue
        if host.deploy_target is None:
            skipped.append({"name": host.name, "reason": "no-deploy-user"})
            continue
        plan.append(
            {
                "name": host.name,
                "target": host.deploy_target,
                "critical": host.critical,
            }
        )

    if json_output:
        _emit_json({"hosts": plan, "skipped": skipped})
        return
    for entry in skipped:
        reason = (
            "skipped (dormant)"
            if entry["reason"] == "dormant"
            else "has no deploy_user; cannot reconcile (skipping)"
        )
        typer.echo(f"nixos host '{entry['name']}' {reason}", err=True)
    for entry in plan:
        reachability = "critical" if entry["critical"] else "optional"
        typer.echo(f"{entry['name']}\t{entry['target']}\t{reachability}")


@app.command("vm-definitions", rich_help_panel=_PIPELINE_PANEL)
def vm_definitions(
    node: str = typer.Option(..., "--node", help="Node whose VMs to list."),
    root: Path | None = ROOT_OPTION,
    json_output: bool = JSON_OPTION,
) -> None:
    """Emit the VM definitions a libvirt node applies to itself (T-128).

    Tab-separated ``<vm>\\t<memory MiB>\\t<disk path>\\t<devices,...>`` per VM;
    ``--json`` adds the rendered definition and the disk size, which is what
    ``medusactl vm`` consumes.
    """
    paths = _paths(root)
    try:
        loaded = _load_all(paths, on_diagnostics=lambda _: None)
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(str(error))

    rendered = render_libvirt(
        loaded.libvirt_model, paths.templates_dir, paths.generated_dir
    )
    vms = [
        {
            "name": domain.name,
            "memory_mib": domain.memory_mib,
            "disk_path": domain.disk_path,
            "disk_size_mib": domain.disk_size_mib,
            "installer_iso": domain.installer_iso,
            "passthrough": [device.address for device in domain.passthrough],
            "definition": rendered[
                paths.generated_dir / "libvirt" / domain.node / f"{domain.name}.xml"
            ],
        }
        for domain in loaded.libvirt_model.domains
        if domain.node == node
    ]
    if json_output:
        _emit_json({"node": node, "vms": vms})
        return
    for vm in vms:
        typer.echo(
            f"{vm['name']}\t{vm['memory_mib']}\t{vm['disk_path']}\t"
            f"{','.join(vm['passthrough'])}"
        )


@app.command("sops-config", rich_help_panel=_PIPELINE_PANEL)
def sops_config(root: Path | None = ROOT_OPTION) -> None:
    """Print the generated .sops.yaml without requiring the secret files.

    A secret is created with this config (it carries the recipients of the
    hosts that reference it), so it must be obtainable before the secret
    exists -- every other command fails on a referenced secret that is
    missing. Use: ``medusa sops-config > /tmp/sops.yaml`` then
    ``sops --config /tmp/sops.yaml secrets/<path>.sops.yaml``."""
    paths = _paths(root)
    try:
        loaded = _load_all(
            paths, on_diagnostics=lambda _: None, require_secret_sources=False
        )
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(str(error))
    files = render_sops_config(
        loaded.sops_model, paths.templates_dir, paths.generated_dir
    )
    typer.echo(files[paths.generated_dir / ".sops.yaml"], nl=False)


@app.command("nixos-flake", rich_help_panel=_PIPELINE_PANEL)
def nixos_flake(root: Path | None = ROOT_OPTION) -> None:
    """Print the generated flake.nix, ignoring any committed lock.

    Consumed by `medusactl lock-update`: a lock for an older nixpkgs ref fails
    every other command, so the flake to re-lock must be obtainable without
    it. Prints nothing when the fleet has no NixOS hosts."""
    paths = _paths(root)
    try:
        loaded = _load_all(
            paths, on_diagnostics=lambda _: None, use_flake_lock=False
        )
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(str(error))
    files = render_nixos(loaded.nixos_model, paths.templates_dir, paths.generated_dir)
    flake = files.get(paths.generated_dir / "nixos" / "flake.nix")
    if flake is not None:
        typer.echo(flake, nl=False)


@app.command("darwin-flake", rich_help_panel=_PIPELINE_PANEL)
def darwin_flake(root: Path | None = ROOT_OPTION) -> None:
    """Print the generated darwin flake.nix, ignoring any committed lock.
    Consumed by `medusactl lock-update`; prints nothing without darwin hosts
    (T-133)."""
    paths = _paths(root)
    try:
        loaded = _load_all(
            paths, on_diagnostics=lambda _: None, use_flake_lock=False
        )
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(str(error))
    files = render_darwin(loaded.darwin_model, paths.templates_dir, paths.generated_dir)
    flake = files.get(paths.generated_dir / "darwin" / "flake.nix")
    if flake is not None:
        typer.echo(flake, nl=False)


@app.command("darwin-deploy-plan", rich_help_panel=_PIPELINE_PANEL)
def darwin_deploy_plan(
    root: Path | None = ROOT_OPTION,
    json_output: bool = JSON_OPTION,
) -> None:
    """Emit the darwin deploy plan consumed by `medusactl deploy`: one
    ``<host>\\t<user@endpoint>\\t<critical|optional>`` line per active darwin
    host. The flake attribute is the host name. Dormant hosts are skipped
    (T-133)."""
    paths = _paths(root)
    try:
        loaded = _load_all(paths, on_diagnostics=lambda _: None)
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(str(error))
    plan = [
        {"name": host.name, "target": host.deploy_target, "critical": host.critical}
        for host in loaded.darwin_model.hosts
        if not host.dormant
    ]
    skipped = [
        {"name": host.name, "reason": "dormant"}
        for host in loaded.darwin_model.hosts
        if host.dormant
    ]
    if json_output:
        _emit_json({"hosts": plan, "skipped": skipped})
        return
    for entry in skipped:
        typer.echo(f"darwin host '{entry['name']}' skipped (dormant)", err=True)
    for entry in plan:
        reachability = "critical" if entry["critical"] else "optional"
        typer.echo(f"{entry['name']}\t{entry['target']}\t{reachability}")


@app.command("list-stacks", rich_help_panel=_PIPELINE_PANEL)
def list_stacks_cmd(
    root: Path | None = ROOT_OPTION,
    json_output: bool = JSON_OPTION,
) -> None:
    """List rendered Compose stacks, one per line.

    Tab-separated ``<stack>\\t<host>\\t<svc,svc,...>\\t<platform>\\t<state>``.
    ``<stack>`` is the stack's inventory name — the identity
    ``medusactl compose <verb> <stack>`` targets — falling back to the host
    name for a stackless service group. The compose verbs resolve
    stack->host from this output to reach hosts over SSH; the state column
    is what medusactl routes on (T-092). See T-082.
    """
    paths = _paths(root)
    try:
        loaded = _load_all(paths, on_diagnostics=lambda _: None)
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(str(error))

    hosts_by_name = {host.name: host for host in loaded.dns_model.hosts}
    rows = sorted(
        (
            (
                compose_file.stack or compose_file.host,
                compose_file.host,
                sorted(service.name for service in compose_file.services),
                hosts_by_name[compose_file.host].platform,
                "dormant" if hosts_by_name[compose_file.host].is_dormant else "active",
            )
            for compose_file in loaded.services_model.compose
        ),
        key=lambda row: (row[0], row[1]),
    )
    if json_output:
        programs_by_stack: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for record in loaded.services_model.services:
            for program in record.programs:
                programs_by_stack.setdefault(
                    (record.stack or record.host, record.host), []
                ).append(
                    {
                        "name": program.name,
                        "service": record.name,
                        "command": list(program.command),
                    }
                )
        _emit_json(
            {
                "stacks": [
                    {
                        "stack": stack,
                        "host": host,
                        "services": services,
                        "platform": platform,
                        "state": state,
                        "programs": sorted(
                            programs_by_stack.get((stack, host), []),
                            key=lambda program: program["name"],
                        ),
                    }
                    for stack, host, services, platform, state in rows
                ]
            }
        )
        return
    for stack, host, services, platform, state in rows:
        typer.echo(f"{stack}\t{host}\t{','.join(services)}\t{platform}\t{state}")


# --- Host inventory ops -----------------------------------------------------
#
# Mutate inventory/dns.yaml with comment-preserving round-trip. Each command
# validates the mutated document against the full schema + cross-reference
# pipeline so a bad edit fails before the file is touched. The commands do
# not run `medusa render` themselves; callers (medusactl) chain that
# explicitly so each step is observable.


def _save_dns_with_rollback(doc: Any, paths: ProjectPaths) -> None:
    # Save then validate. Without rollback, a cross-reference failure would
    # leave dns.yaml mutated on disk while the operation reported failure.
    # In-memory bytes are enough; longer-term undo lives in git (T-038).
    original = paths.dns_inventory.read_bytes()
    save_dns_doc(doc, paths.dns_inventory)
    try:
        _load_all(paths, on_diagnostics=lambda _: None)
    except (ValidationError, ValueError, NotImplementedError):
        paths.dns_inventory.write_bytes(original)
        raise


def _save_inventory_atomic(
    paths: ProjectPaths,
    edits: dict[Path, str],
) -> None:
    """Write multiple inventory files as a single atomic unit.

    Captures each target's current bytes in memory, writes the proposed
    contents, runs the full validation pipeline, and restores every
    original if validation fails. Files that did not exist before are
    unlinked on rollback rather than restored to empty.
    """
    originals: dict[Path, bytes | None] = {}
    for path in edits:
        originals[path] = path.read_bytes() if path.exists() else None
    try:
        for path, contents in edits.items():
            path.write_text(contents, encoding="utf-8")
        _load_all(paths, on_diagnostics=lambda _: None)
    except (ValidationError, ValueError, NotImplementedError):
        for path, original in originals.items():
            if original is None:
                if path.exists():
                    path.unlink()
            else:
                path.write_bytes(original)
        raise


def _emit_dry_run_multi(
    paths: ProjectPaths, edits: dict[Path, str], summary: str
) -> None:
    """Print a unified diff per touched file, then validate the proposed
    state against the full pipeline by writing-then-restoring. Mirrors
    ``_emit_dry_run`` but spans multiple files."""
    for path, proposed in edits.items():
        rel = path.relative_to(paths.root)
        original = path.read_text(encoding="utf-8") if path.exists() else ""
        diff = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                proposed.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        if diff:
            typer.echo(_colorize_diff(diff), nl=False, color=True)
        else:
            typer.echo(f"(no textual change to {rel})")

    try:
        _load_all(paths, on_diagnostics=lambda _: None)
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(
            f"inventory is already invalid before this edit "
            f"(this is not caused by the dry-run target):\n  {error}\n"
            f"fix the underlying inventory first, then re-run --dry-run"
        )

    snapshots: dict[Path, bytes | None] = {}
    for path in edits:
        snapshots[path] = path.read_bytes() if path.exists() else None
    try:
        for path, contents in edits.items():
            path.write_text(contents, encoding="utf-8")
        try:
            _load_all(paths, on_diagnostics=lambda _: None)
        except (ValidationError, ValueError, NotImplementedError) as error:
            _fail(f"proposed edit fails validation:\n  {error}")
    finally:
        for path, original in snapshots.items():
            if original is None:
                if path.exists():
                    path.unlink()
            else:
                path.write_bytes(original)

    _succeed(f"DRY-RUN: {summary}; no inventory files modified.")


def _validate_proposed_doc(doc: Any, paths: ProjectPaths) -> None:
    # Write the proposed doc to disk, run the full pipeline against it,
    # then unconditionally restore the original. Used by --dry-run paths
    # so the operator gets the same validation guarantee as a real save.
    original = paths.dns_inventory.read_bytes()
    save_dns_doc(doc, paths.dns_inventory)
    try:
        _load_all(paths, on_diagnostics=lambda _: None)
    finally:
        paths.dns_inventory.write_bytes(original)


def _diff_proposed_doc(doc: Any, paths: ProjectPaths) -> str:
    original = paths.dns_inventory.read_text(encoding="utf-8")
    proposed = serialize_dns_doc(doc)
    return "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            proposed.splitlines(keepends=True),
            fromfile=f"a/{paths.dns_inventory.name}",
            tofile=f"b/{paths.dns_inventory.name}",
        )
    )


def _emit_dry_run(doc: Any, paths: ProjectPaths, summary: str) -> None:
    """Print the diff first so the operator sees the intended edit even
    if validation fails, then check the on-disk baseline before the
    proposed doc so unrelated inventory damage is reported distinctly
    from problems caused by the proposed edit itself."""
    rel = paths.dns_inventory.relative_to(paths.root)
    diff = _diff_proposed_doc(doc, paths)
    if diff:
        typer.echo(_colorize_diff(diff), nl=False, color=True)
    else:
        typer.echo(f"(no textual change to {rel})")

    try:
        _load_all(paths, on_diagnostics=lambda _: None)
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(
            f"inventory is already invalid before this edit "
            f"(this is not caused by the dry-run target):\n  {error}\n"
            f"fix the underlying inventory first, then re-run --dry-run"
        )

    try:
        _validate_proposed_doc(doc, paths)
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(f"proposed edit fails validation:\n  {error}")

    _succeed(f"DRY-RUN: {summary}; {rel} not modified.")


def _host_dependents(paths: ProjectPaths, name: str) -> list[str]:
    refs: list[str] = []
    storage = parse_storage_inventory(load_optional_yaml(paths.storage_inventory))
    for export in storage.exports:
        if export.server == name:
            refs.append(f"storage export {export.id!r} (server)")
    for mount in storage.mounts:
        if name in mount.host:
            refs.append(f"storage mount {mount.id!r} (host)")
    services = parse_services_inventory(load_yaml(paths.services_inventory))
    for service in services.services:
        if service.host == name:
            refs.append(f"service {service.id!r} (host)")
    return refs


def _host_in_dns(doc: Any, name: str) -> bool:
    return find_host_index(doc, name) is not None


@app.command("add-host", rich_help_panel=_INVENTORY_PANEL)
def add_host_cmd(
    name: str = typer.Argument(..., help="Short host name (e.g. 'host01')."),
    ip: str = typer.Option(..., "--ip", help="IPv4 or IPv6 address."),
    bootstrap_ip: str | None = typer.Option(
        None,
        "--bootstrap-ip",
        help=(
            "Temporary cutover address. When set, the host is seeded into "
            "the controller's /etc/hosts at this address until real DNS is "
            "live for it; clear with `medusa promote-host`. Must differ "
            "from --ip."
        ),
    ),
    zone: list[str] = typer.Option(
        ..., "--zone", help="DNS zone name. Repeat for multiple zones."
    ),
    alias: list[str] = typer.Option(
        [], "--alias", help="Optional DNS alias. Repeat for multiple."
    ),
    deploy_user: str | None = typer.Option(
        None,
        "--deploy-user",
        help=(
            "Mark host as managed: the SSH user deploy dispatch connects "
            "as. Writes platform: nixos (the only onboarding platform); "
            "omit for an unmanaged DNS-only record."
        ),
    ),
    manage_network: bool = typer.Option(
        False,
        "--manage-network",
        help=(
            "Opt this host into Medusa-managed static networking. Medusa "
            "installs systemd-networkd and performs a guarded DHCP->static "
            "cutover to --ip during deploy. Override fields fall back to the "
            "global network: defaults. NEVER set on Proxmox/bridge hosts."
        ),
    ),
    net_interface: str | None = typer.Option(
        None, "--net-interface", help="Per-host network override: NIC name."
    ),
    net_prefix: int | None = typer.Option(
        None, "--net-prefix", help="Per-host network override: CIDR prefix length."
    ),
    net_gateway: str | None = typer.Option(
        None, "--net-gateway", help="Per-host network override: default gateway."
    ),
    net_nameserver: list[str] = typer.Option(
        [],
        "--net-nameserver",
        help="Per-host network override: nameserver. Repeat for multiple.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Replace an existing host of the same name instead of failing.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Validate the proposed edit and print a unified diff; do not write.",
    ),
    root: Path | None = ROOT_OPTION,
) -> None:
    """Append a host to inventory/dns.yaml (or replace with --force)."""
    paths = _paths(root)
    if not manage_network and (
        net_interface is not None
        or net_prefix is not None
        or net_gateway is not None
        or net_nameserver
    ):
        _fail("--net-* overrides require --manage-network")
    try:
        doc = load_dns_doc(paths.dns_inventory)
        fields = HostFields(
            name=name,
            ip=ip,
            zones=tuple(zone),
            aliases=tuple(alias),
            deploy_user=deploy_user,
            # A managed record must claim its deploy engine (T-108); nixos is
            # the only platform new records can onboard to.
            platform="nixos" if deploy_user is not None else None,
            bootstrap_ip=bootstrap_ip,
            manage_network=manage_network,
            net_interface=net_interface,
            net_prefix=net_prefix,
            net_gateway=net_gateway,
            net_nameservers=tuple(net_nameserver),
        )
        mutated = add_host(doc, fields, replace=force)
        if not mutated:
            _succeed(f"Host {name!r} already present with identical fields.")
            return

        if dry_run:
            _emit_dry_run(doc, paths, f"would write host {name!r}")
            return

        _save_dns_with_rollback(doc, paths)
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(str(error))

    _succeed(f"Host {name!r} written to {paths.dns_inventory.name}.")


@app.command("remove-host", rich_help_panel=_INVENTORY_PANEL)
def remove_host_cmd(
    name: str = typer.Argument(..., help="Host name to remove."),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Validate the proposed edit and print a unified diff; do not write.",
    ),
    remove_mounts: bool = typer.Option(
        False,
        "--remove-mounts",
        help=(
            "Drop the host from every storage mount host list. Mounts whose "
            "host list empties are removed entirely."
        ),
    ),
    remove_exports: bool = typer.Option(
        False,
        "--remove-exports",
        help="Remove every storage export whose server is this host.",
    ),
    remove_services: bool = typer.Option(
        False,
        "--remove-services",
        help="Remove every service entry whose host is this host.",
    ),
    cascade: bool = typer.Option(
        False,
        "--cascade",
        help=(
            "Imply --remove-mounts, --remove-exports, and --remove-services. "
            "Full sweep of references in one shot."
        ),
    ),
    root: Path | None = ROOT_OPTION,
) -> None:
    """Strip a host entry from inventory/dns.yaml.

    By default, refuses to remove a host that is still referenced from
    storage or services. Pass the per-category --remove-* flags (or
    --cascade for all three) to also clean up the references in the
    same atomic operation.
    """
    if cascade:
        remove_mounts = True
        remove_exports = True
        remove_services = True

    paths = _paths(root)
    try:
        dns_doc = load_dns_doc(paths.dns_inventory)
        present = _host_in_dns(dns_doc, name)
        dependents = _host_dependents(paths, name)

        if not present:
            if dependents:
                formatted = "\n  ".join(dependents)
                _fail(
                    f"host {name!r} is not in {paths.dns_inventory.name}, but "
                    f"the following inventory entries still reference it:\n"
                    f"  {formatted}\n"
                    f"fix or remove these refs (the host is already gone "
                    f"from dns.yaml)"
                )
            _succeed(f"Host {name!r} was not present; nothing to do.")
            return

        if dependents and not (remove_mounts or remove_exports or remove_services):
            formatted = "\n  ".join(dependents)
            _fail(
                f"host {name!r} is referenced by:\n  {formatted}\n"
                f"remove or reassign these refs before removing the host, "
                f"or re-run with --cascade (or the more specific "
                f"--remove-mounts / --remove-exports / --remove-services)"
            )

        storage_doc = load_storage_doc(paths.storage_inventory)
        services_doc = load_services_doc(paths.services_inventory)

        actions: list[str] = []
        orphaned_by_exports: list[str] = []

        if remove_exports:
            removed_export_ids, orphaned_by_exports = remove_host_exports(
                storage_doc, name
            )
            if orphaned_by_exports and not remove_mounts:
                formatted = ", ".join(orphaned_by_exports)
                _fail(
                    f"--remove-exports would orphan storage mounts: {formatted}\n"
                    f"also pass --remove-mounts (or --cascade) to clean up "
                    f"those mounts in the same operation"
                )
            for export_id in removed_export_ids:
                actions.append(f"remove storage export {export_id!r}")

        if remove_mounts:
            touched, removed = remove_host_from_mounts(storage_doc, name)
            for mount_id in touched:
                actions.append(f"drop {name!r} from storage mount {mount_id!r}")
            for mount_id in removed:
                actions.append(f"remove empty storage mount {mount_id!r}")
            # Drop any mount that pointed at a removed export so the
            # storage doc does not validate with dangling export refs.
            still_orphaned = [m for m in orphaned_by_exports if m not in removed]
            also_removed = _remove_mounts_by_id(storage_doc, still_orphaned)
            for mount_id in also_removed:
                removed.append(mount_id)
                actions.append(f"remove orphaned storage mount {mount_id!r}")
            if removed:
                service_refs = _services_referencing_mounts(services_doc, removed)
                if service_refs and not remove_services:
                    formatted = ", ".join(sorted(service_refs))
                    _fail(
                        f"--remove-mounts would leave services pointing at "
                        f"removed mounts: {formatted}\n"
                        f"also pass --remove-services (or --cascade)"
                    )

        if remove_services:
            removed_service_ids = remove_host_services(services_doc, name)
            for service_id in removed_service_ids:
                actions.append(f"remove service {service_id!r}")

        remove_host(dns_doc, name)
        actions.append(f"remove host {name!r}")

        edits: dict[Path, str] = {
            paths.dns_inventory: serialize_dns_doc(dns_doc),
            paths.storage_inventory: serialize_storage_doc(storage_doc),
            paths.services_inventory: serialize_services_doc(services_doc),
        }

        # Drop edits that are no-ops to keep the diff tidy and to avoid
        # rewriting files we did not touch.
        for path in list(edits):
            if path.exists() and path.read_text(encoding="utf-8") == edits[path]:
                del edits[path]

        summary = "; ".join(actions) if actions else f"remove host {name!r}"

        if dry_run:
            _emit_dry_run_multi(paths, edits, f"would {summary}")
            return

        flags = []
        if remove_mounts:
            flags.append("--remove-mounts")
        if remove_exports:
            flags.append("--remove-exports")
        if remove_services:
            flags.append("--remove-services")
        if cascade:
            flags.append("--cascade")
        _save_inventory_atomic(paths, edits)
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(str(error))

    applied = summary.replace("drop ", "dropped ").replace("remove ", "removed ")
    _succeed(f"Host {name!r}: {applied}.")


def _remove_mounts_by_id(storage_doc: Any, mount_ids: list[str]) -> list[str]:
    if not mount_ids:
        return []
    target = set(mount_ids)
    mounts = storage_doc.get("mounts")
    if mounts is None:
        return []
    survivors = type(mounts)()
    removed: list[str] = []
    for mount in mounts:
        if isinstance(mount, dict) and mount.get("id") in target:
            removed.append(mount.get("id", ""))
            continue
        survivors.append(mount)
    storage_doc["mounts"] = survivors
    return removed


def _services_referencing_mounts(services_doc: Any, mount_ids: list[str]) -> set[str]:
    refs: set[str] = set()
    mount_set = set(mount_ids)
    for service in services_doc.get("services") or []:
        if not isinstance(service, dict):
            continue
        for entry in service.get("mounts") or []:
            if isinstance(entry, dict) and entry.get("mount") in mount_set:
                refs.add(service.get("id", ""))
    return refs


@app.command("promote-host", rich_help_panel=_INVENTORY_PANEL)
def promote_host_cmd(
    name: str = typer.Argument(..., help="Host name to promote."),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Validate the proposed edit and print a unified diff; do not write.",
    ),
    root: Path | None = ROOT_OPTION,
) -> None:
    """Clear bootstrap_ip on a host so it drops out of the controller's
    /etc/hosts bootstrap block. Idempotent: no-op when the host already
    has no bootstrap_ip set. Run this once real DNS is authoritative for
    the host."""
    paths = _paths(root)
    try:
        doc = load_dns_doc(paths.dns_inventory)
        try:
            mutated = clear_bootstrap_ip(doc, name)
        except KeyError:
            _fail(f"host {name!r} is not in {paths.dns_inventory.name}")

        if not mutated:
            _succeed(
                f"Host {name!r} has no bootstrap_ip; nothing to do "
                f"(already promoted)."
            )
            return

        if dry_run:
            _emit_dry_run(doc, paths, f"would clear bootstrap_ip on host {name!r}")
            return

        _save_dns_with_rollback(doc, paths)
    except (ValidationError, ValueError, NotImplementedError) as error:
        _fail(str(error))

    _succeed(f"Host {name!r} promoted; bootstrap_ip cleared.")


@app.command("list-hosts", rich_help_panel=_INVENTORY_PANEL)
def list_hosts_cmd(
    managed_only: bool = typer.Option(
        False,
        "--managed-only",
        help="Show only hosts that have deploy_user set.",
    ),
    root: Path | None = ROOT_OPTION,
    json_output: bool = JSON_OPTION,
) -> None:
    """Print the host inventory in a compact table.

    Prefix: ``M`` = managed (deploy_user set), ``-`` = unmanaged. The
    prefix layout survives for eyeballs, but machine consumers use
    ``--json`` (T-099); grepping the table is the legacy contract.
    """
    paths = _paths(root)
    try:
        doc = load_dns_doc(paths.dns_inventory)
    except (ValueError, FileNotFoundError) as error:
        _fail(str(error))

    hosts = list_managed_hosts(doc) if managed_only else list_hosts(doc)

    if json_output:
        _emit_json(
            {
                "hosts": [
                    {
                        "name": host.get("name"),
                        "ip": str(host.get("ip")),
                        "zones": list(host.get("zones") or []),
                        "user": host.get("deploy_user"),
                        "platform": host.get("platform"),
                        "state": host.get("state") or "active",
                        "controller": bool(host.get("controller")),
                    }
                    for host in _sort_hosts_by_ip(hosts)
                ]
            }
        )
        return

    if not hosts:
        _succeed("(no hosts)")
        return

    hosts = _sort_hosts_by_ip(hosts)

    for host in hosts:
        letter = "M" if host.get("deploy_user") else "-"
        zones = ",".join(host.get("zones") or [])
        user = host.get("deploy_user") or ""
        platform = host.get("platform") or ""
        typer.echo(
            f"{letter} {host.get('name'):<20} {str(host.get('ip')):<18} "
            f"zones={zones:<12} user={user:<10} platform={platform}"
        )


def _sort_hosts_by_ip(hosts: Any) -> tuple[dict[str, Any], ...]:
    """Sort hosts by numeric IP, then name. Malformed IPs sort last
    (warned to stderr) so a mid-edit inventory still prints.
    """
    import ipaddress

    def key(host: dict[str, Any]) -> tuple[int, Any, str]:
        ip_str = str(host.get("ip") or "")
        try:
            addr = ipaddress.ip_address(ip_str)
            # IPv4 sorts before IPv6 (bucket 0 vs 1). Within a bucket,
            # ipaddress objects compare numerically.
            bucket = 0 if isinstance(addr, ipaddress.IPv4Address) else 1
            return (bucket, addr, str(host.get("name") or ""))
        except ValueError:
            typer.echo(
                f"WARNING  host {host.get('name')!r} has malformed ip "
                f"{ip_str!r}; sorting last",
                err=True,
            )
            # Bucket 2 keeps malformed entries after both v4 and v6.
            # ipaddress.IPv6Address(0) is just a sentinel so the tuple
            # element types match the other branch.
            return (2, ipaddress.IPv6Address(0), str(host.get("name") or ""))

    return tuple(sorted(hosts, key=key))


