from pathlib import Path

from medusa.model.libvirt import LibvirtModel
from medusa.render.templates import render_template


def render_libvirt(
    model: LibvirtModel,
    templates_dir: Path,
    generated_dir: Path,
) -> dict[Path, str]:
    """Render one libvirt domain definition per VM, grouped by node (T-128)."""
    return {
        generated_dir / "libvirt" / domain.node / f"{domain.name}.xml": render_template(
            templates_dir, "libvirt/domain.xml.j2", {"domain": domain}
        )
        for domain in model.domains
    }
