from pathlib import Path

from medusa.model.darwin import DarwinModel
from medusa.render.compose import _render_compose_file, _render_env_file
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
        for stack in host.stacks:
            stack_dir = root / "stacks" / host.name / stack.name
            files[stack_dir / "docker-compose.yml"] = _render_compose_file(
                stack.compose_file, templates_dir
            )
            for service in stack.compose_file.services:
                for file in service.files:
                    files[stack_dir / file.path] = file.content
            for env_file in stack.env_files:
                files[stack_dir / env_file.path] = _render_env_file(env_file)
        for staged in host.staged_secrets:
            files[root / "secrets-enc" / staged.staged] = staged.ciphertext
        if host.models is not None:
            models_dir = root / "models" / host.name
            files[models_dir / "llama-swap.yaml"] = render_template(
                templates_dir, "darwin/llama-swap.yaml.j2", {"models": host.models}
            )
            for env in host.models.environments:
                files[models_dir / f"{env.name}.txt"] = env.requirements
    return files


def stage_darwin_configs(
    files: dict[Path, str],
    model: DarwinModel,
    generated_dir: Path,
) -> None:
    """Copy each stack's rendered traefik/homepage/auth configs into its
    staged tree, as ``stage_nixos_configs`` does for NixOS hosts."""
    for host in model.hosts:
        for stack in host.stacks:
            for config in stack.config_files:
                source = generated_dir / config.source
                if source not in files:
                    raise ValueError(
                        f"staged config source '{config.source}' for host "
                        f"'{host.name}' was not rendered"
                    )
                files[
                    generated_dir / "darwin" / "stacks" / host.name / stack.name
                    / config.dest
                ] = files[source]
