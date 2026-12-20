from pydantic import BaseModel, ConfigDict


class PciDevice(BaseModel):
    model_config = ConfigDict(frozen=True)

    # Full address (``0000:01:00.0``), plus its parts as the hex literals
    # libvirt's address element takes.
    address: str
    domain: str
    bus: str
    slot: str
    function: str


class LibvirtDomain(BaseModel):
    """One VM on a libvirt node, fully derived for the domain template
    (T-128)."""

    model_config = ConfigDict(frozen=True)

    name: str
    node: str
    memory_mib: int
    vcpus: int
    disk_path: str
    disk_size_mib: int
    # Booted when the disk is still empty; absent file = no CD-ROM medium.
    installer_iso: str
    bridge: str
    # Stable across re-renders so the guest's interface naming and any DHCP
    # reservation survive.
    mac: str
    passthrough: tuple[PciDevice, ...]


class LibvirtModel(BaseModel):
    """VMs hosted on libvirt nodes. Empty when no host declares ``vm``."""

    model_config = ConfigDict(frozen=True)

    domains: tuple[LibvirtDomain, ...]
