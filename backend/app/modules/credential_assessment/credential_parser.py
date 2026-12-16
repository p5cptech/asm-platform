from __future__ import annotations


def parse_lines(value: str, label: str, limit: int = 5) -> list[str]:
    values: list[str] = []
    for raw in (value or "").splitlines():
        item = raw.strip()
        if not item or item.startswith("#"):
            continue
        if any(ch in item for ch in ("\x00", "\r", "\n")):
            raise ValueError(f"{label} contains an invalid control character")
        if ":" in item:
            raise ValueError(f"{label} entries cannot contain ':' because Hydra pair files use username:password format")
        if item not in values:
            values.append(item)
    if not values:
        raise ValueError(f"At least one {label.lower()} entry is required")
    if len(values) > limit:
        raise ValueError(f"{label} is limited to {limit} approved entries per assessment")
    return values


def build_approved_pairs(usernames: str, passwords: str, max_pairs: int = 5) -> list[tuple[str, str]]:
    users = parse_lines(usernames, "Username List", max_pairs)
    secrets = parse_lines(passwords, "Password List", max_pairs)
    if len(users) != len(secrets):
        raise ValueError(
            "For safety, username and password lists must contain the same number of lines. "
            "Each line is assessed as one explicitly approved username/password pair; "
            "Cartesian-product password spraying is not supported."
        )
    return list(zip(users, secrets))
