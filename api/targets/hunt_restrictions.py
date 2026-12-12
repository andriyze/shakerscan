"""Operator-only denial rules. Free-form prose never grants or removes permissions."""
from __future__ import annotations

import re
from fastapi import HTTPException

RULES = frozenset({"hold", "passive-only", "no-credentials", "no-mutations", "freeze-grants"})


def restrictions(text: str) -> list[str]:
    values = set()
    for line in text.splitlines():
        if not line.strip().lower().startswith("hunt-restrictions"):
            continue
        match = re.fullmatch(r"hunt-restrictions\s*:\s*(.+)", line.strip().lower())
        entries = {value.strip() for value in match.group(1).split(",")} if match else set()
        if not entries or entries - RULES:
            raise HTTPException(422, "Invalid Hunt-Restrictions. Allowed values are " + ", ".join(sorted(RULES)))
        values.update(entries)
    return sorted(values)


def check_start(rules, contract, policy, preauthorized):
    if not rules:
        return
    credentials = bool(policy.get("credential_access") or contract.credential_refs or
                       contract.saved_logins or preauthorized or policy.get("allow_identity_headers"))
    mutation = any(policy.get(flag) for flag in ("mutation_allowed", "allow_state_changing_http",
                                                 "allow_account_creation"))
    if ("hold" in rules or set(rules) - RULES or contract.allow or contract.proposed_allow
            or ("passive-only" in rules and contract.policy.is_privileged(credentials_requested=credentials))
            or ("no-credentials" in rules and credentials)
            or ("no-mutations" in rules and mutation)):
        raise HTTPException(403, {"error": "customer_restriction",
                                  "message": "Target restrictions prohibit this start.", "rules": rules})
