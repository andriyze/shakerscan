"""Operator-created, revocable run leases for the optional planner-only listener.

This is ingress authentication, not a second Hunt approval/budget registry. The
canonical run retains every execution permission. No lease-issuing HTTP route
exists on the planner listener, and the client receives only a random bearer.

A grant file holds one lease, or a list of up to ``MAX_SLOT_LEASES`` leases for
one Hunt, each naming its planner slot (``planner_slot``, default ``lead``). The
gateway then knows which slot a bearer belongs to, instead of trusting a header.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from uuid import UUID, uuid4

MAX_LEASE_SECONDS = 24 * 60 * 60
MAX_SLOT_LEASES = 8
MAX_CONFIG_BYTES = 4096 * 3
_FIELDS = frozenset({'schema_version', 'enabled', 'hunt_id', 'planner_id', 'token_sha256',
                     'issued_at', 'expires_at'})
_SLOT = re.compile(r'[a-z][a-z0-9_-]{0,31}')


@dataclass(frozen=True)
class PlannerLease:
    hunt_id: str
    planner_id: str
    token_sha256: str
    issued_at: int
    expires_at: int
    slot: str = 'lead'

    @classmethod
    def parse(cls, value: object, *, now: float) -> 'PlannerLease':
        if not isinstance(value, dict) or not _FIELDS <= set(value) <= _FIELDS | {'planner_slot'}:
            raise ValueError('Invalid planner lease')
        slot = value.get('planner_slot', 'lead')
        if not isinstance(slot, str) or not _SLOT.fullmatch(slot) or slot == 'engine':
            raise ValueError('Invalid planner slot')
        if value['schema_version'] != 'hunt-planner-lease/v1' or value['enabled'] is not True:
            raise ValueError('Planner lease is disabled or unsupported')
        issued, expires = value['issued_at'], value['expires_at']
        if (type(issued) is not int or type(expires) is not int
                or not 0 < expires - issued <= MAX_LEASE_SECONDS
                or issued > now or expires <= now):
            raise ValueError('Planner lease is not current')
        digest = value['token_sha256']
        if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ValueError('Invalid planner credential digest')
        return cls(str(UUID(value['hunt_id'])), str(UUID(value['planner_id'])), digest, issued, expires,
                   slot)

    def accepts(self, token: str) -> bool:
        if not re.fullmatch(r'[A-Za-z0-9_-]{43,256}', token):
            return False
        return hmac.compare_digest(hashlib.sha256(token.encode('ascii')).hexdigest(), self.token_sha256)


def parse_leases(value: object, *, now: float) -> tuple[PlannerLease, ...]:
    """One lease, or a list of slot leases for one Hunt; every one must be current and distinct."""
    records = value if isinstance(value, list) else [value]
    if not 1 <= len(records) <= MAX_SLOT_LEASES:
        raise ValueError('A grant file holds 1 to 8 planner leases')
    leases = tuple(PlannerLease.parse(record, now=now) for record in records)
    for field in ('slot', 'planner_id', 'token_sha256'):
        if len({getattr(lease, field) for lease in leases}) != len(leases):
            raise ValueError(f'Planner leases repeat a {field}')
    if len({lease.hunt_id for lease in leases}) != 1:
        raise ValueError('Planner leases in one grant file name one Hunt')
    return leases


def load_leases(path: Path, *, now: float | None = None) -> tuple[PlannerLease, ...]:
    """Read on every request: removal, expiry and atomic replacement revoke access.

    The grant file belongs to the listener's OS identity, is not group/world
    accessible and must not be mounted into the planner. File permissions are a
    useful check, not an isolation claim against a same-UID local coding agent.
    """
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CONFIG_BYTES
                or info.st_mode & 0o077
                or (hasattr(os, 'geteuid') and info.st_uid != os.geteuid())):
            raise ValueError('Planner lease file must be owner-only regular data')
        raw = handle.read(MAX_CONFIG_BYTES + 1)
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError('Planner lease is too large')
    return parse_leases(json.loads(raw), now=time.time() if now is None else now)


def load_lease(path: Path, *, now: float | None = None) -> PlannerLease:
    """The single lease of a one-planner grant file."""
    leases = load_leases(path, now=now)
    if len(leases) != 1:
        raise ValueError('Grant file holds slot leases; read it with load_leases')
    return leases[0]


def slot_token_path(token_path: Path, slot: str) -> Path:
    """Where a slot lease's bearer is written: the token path with ``.<slot>`` appended."""
    return token_path.with_name(f'{token_path.name}.{slot}')


def slot_names(count: int) -> tuple[str, ...]:
    """``--slots N``: the lead and N-1 sub-planners named s1, s2, ..."""
    if type(count) is not int or not 2 <= count <= MAX_SLOT_LEASES:
        raise ValueError('Slot leases are for 2 to 8 planners')
    return ('lead',) + tuple(f's{index}' for index in range(1, count))


def write_lease(hunt_id: str, grant_path: Path, token_path: Path, *, seconds: int = 8 * 60 * 60,
                slots: tuple[str, ...] | None = None) -> None:
    """Create, never overwrite, every file. Keep bearer values out of argv/logs.

    Without ``slots`` this is one planner's lease, as before. With ``slots`` each slot gets its own
    lease and bearer, written to ``slot_token_path(token_path, slot)``.
    """
    hunt_id = str(UUID(hunt_id))
    if type(seconds) is not int or not 0 < seconds <= MAX_LEASE_SECONDS:
        raise ValueError('Lease lifetime must be between 1 and 86400 seconds')
    targets = ([(None, token_path)] if slots is None
               else [(slot, slot_token_path(token_path, slot)) for slot in slots])
    if grant_path.resolve() in {path.resolve() for _, path in targets}:
        raise ValueError('Use distinct server grant and planner token files')
    now = int(time.time())
    records, written = [], []
    try:
        # Publish the credentials before the grant, so failure never enables an
        # orphan lease. On failure remove only tokens this invocation created.
        for slot, path in targets:
            token = secrets.token_urlsafe(32)
            with open(path, 'x', opener=lambda name, flags: os.open(name, flags, 0o600)) as handle:
                handle.write(token + '\n')
            written.append(path)
            record = {
                'schema_version': 'hunt-planner-lease/v1', 'enabled': True,
                'hunt_id': hunt_id, 'planner_id': str(uuid4()),
                'token_sha256': hashlib.sha256(token.encode()).hexdigest(),
                'issued_at': now, 'expires_at': now + seconds,
            }
            if slot is not None:
                record['planner_slot'] = slot
            records.append(record)
        grant = records[0] if slots is None else records
        parse_leases(grant, now=now)  # A grant this function writes must also load.
        with open(grant_path, 'x', opener=lambda name, flags: os.open(name, flags, 0o600)) as handle:
            json.dump(grant, handle, sort_keys=True)
            handle.write('\n')
    except Exception:
        for path in written:
            path.unlink()
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hunt-id', required=True)
    parser.add_argument('--grant-file', type=Path, required=True)
    parser.add_argument('--token-file', type=Path, required=True)
    parser.add_argument('--seconds', type=int, default=8 * 60 * 60)
    parser.add_argument('--slots', type=int, default=None,
                        help='Lease 2-8 planner slots (lead, s1, ...); each bearer goes to TOKEN_FILE.<slot>')
    args = parser.parse_args()
    slots = None if args.slots is None else slot_names(args.slots)
    write_lease(args.hunt_id, args.grant_file, args.token_file, seconds=args.seconds, slots=slots)
    if slots is None:
        print('Created an expiring single-Hunt lease; no testing authority was added.')
    else:
        print(f'Created expiring leases for planner slots {", ".join(slots)}; '
              'no testing authority was added.')


if __name__ == '__main__':
    main()
