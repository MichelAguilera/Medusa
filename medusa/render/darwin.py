from pathlib import Path

from medusa.model.darwin import DarwinModel
from medusa.render.templates import render_template


def render_darwin(
    model: DarwinModel,
    templates_dir: Path,
    generated_dir: Path,
) -> dict[Path, str]:
    """Emit ``generated/darwin/``: the flake exposing
    ``darwinConfigurations.<host>``, its committed lock, one module per host,
    and each host's operator-authored escape-hatch module verbatim (T-133)."""
    if not model.hosts:
        return {}

    root = generated_dir / "darwin"
    files: dict[Path, str] = {
        root / "flake.nix": render_template(
            templates_dir, "darwin/flake.nix.j2", {"darwin": model}
        )
    }
    if model.flake_lock is not None:
        files[root / "flake.lock"] = model.flake_lock
    for host in model.hosts:
        files[root / "hosts" / f"{host.name}.nix"] = render_template(
            templates_dir, "darwin/host.nix.j2", {"host": host}
        )
        if host.extra_source is not None:
            files[root / "extra" / f"{host.name}.nix"] = host.extra_source
    return files
