"""Size strings shared by inventory schemas."""

_SIZE_UNITS_MIB = {"M": 1, "G": 1024, "T": 1024 * 1024}


def parse_size_mib(value: str) -> int:
    """``24G`` / ``512M`` / ``1T`` as mebibytes."""
    text = value.strip().upper()
    if len(text) < 2 or text[-1] not in _SIZE_UNITS_MIB or not text[:-1].isdigit():
        raise ValueError(f"size must be a whole number with M, G or T (got {value!r})")
    amount = int(text[:-1])
    if amount < 1:
        raise ValueError(f"size must be positive (got {value!r})")
    return amount * _SIZE_UNITS_MIB[text[-1]]
