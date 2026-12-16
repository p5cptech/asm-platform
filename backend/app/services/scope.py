import re
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from sqlalchemy import select
from ..models import AssetGroup, ScopeEntry

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def normalize_domain(value: str) -> str:
    value = (value or "").strip().rstrip(".").lower()
    if value.startswith("*."):
        value = value[2:]
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized domain name") from exc
    if not _DOMAIN_RE.match(value):
        raise ValueError("Enter a valid fully-qualified domain name")
    return value


def hostname_in_root(hostname: str, root: str) -> bool:
    hostname = (hostname or "").strip().rstrip(".").lower()
    root = (root or "").strip().rstrip(".").lower()
    return hostname == root or hostname.endswith("." + root)


def get_authorized_roots(db: Session, group_id: int) -> list[str]:
    now = datetime.now(timezone.utc)
    rows = db.scalars(select(ScopeEntry).where(
        ScopeEntry.group_id == group_id,
        ScopeEntry.status == "authorized"
    )).all()
    roots = []
    for row in rows:
        if row.valid_until is not None:
            valid_until = row.valid_until
            if valid_until.tzinfo is None:
                valid_until = valid_until.replace(tzinfo=timezone.utc)
            if valid_until < now:
                continue
        roots.append(row.value)
    return roots


def assert_target_authorized(db: Session, group_id: int, target: str) -> tuple[str, str]:
    """Return (normalized target, matching authorized root) or raise ValueError."""
    target = (target or "").strip().lower().rstrip(".")
    if not target:
        raise ValueError("A target is required")
    try:
        normalized = normalize_domain(target)
    except ValueError:
        raise ValueError("Only fully-qualified domain names are accepted by this scan profile")
    roots = get_authorized_roots(db, group_id)
    if not roots:
        raise ValueError("This asset group has no active authorized scope. Add an authorized root domain before scanning.")
    for root in roots:
        if hostname_in_root(normalized, root):
            return normalized, root
    raise ValueError("Target is outside the group's active authorized scope")


def assert_group_has_authorized_scope(db: Session, group: AssetGroup) -> list[str]:
    roots = get_authorized_roots(db, group.id)
    if not roots:
        raise ValueError("No active authorized root domain is configured for this asset group")
    return roots
