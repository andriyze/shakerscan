"""Independent, advisory-only reviews of allowlisted observations. No tools, chat history or redirects."""
from __future__ import annotations

from dataclasses import dataclass, field
import asyncio
import ipaddress
import json
import os
import re
from urllib.parse import urlsplit

from fastapi import HTTPException
import httpx
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal

from .assessment_evidence import digest, redact_text


@dataclass(frozen=True)
class Reviewer:
    id: str
    model: str
    url: str
    origin: str
    key: str = field(repr=False)

    @property
    def route(self):
        return digest([self.id, self.model, self.url])

    def public(self):
        return dict(id=self.id, model=self.model, origin=self.origin, route=self.route)


def providers():
    result = {}
    for identifier, prefix in (("primary", "AI_"), ("secondary", "REVIEW_AI_")):
        url = os.getenv(prefix + "URL", "").strip().rstrip("/")
        model = os.getenv(prefix + "MODEL", "").strip()
        if not url or not model or len(model) > 200:
            continue
        try:
            parsed = urlsplit(url)
            if (not parsed.hostname or parsed.username is not None or parsed.query or parsed.fragment
                    or "\\" in url or any(c.isspace() for c in url) or "%" in parsed.netloc):
                continue
            if parsed.scheme != "https":
                if parsed.scheme != "http":
                    continue
                if parsed.hostname not in ("localhost", "host.docker.internal"):
                    addr = ipaddress.ip_address(parsed.hostname)
                    if not (addr.is_loopback or addr.is_private) or addr.is_link_local or addr.is_unspecified:
                        continue
            host = "[" + parsed.hostname + "]" if ":" in parsed.hostname else parsed.hostname
            origin = f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else "")
            if origin.lower() != f"{parsed.scheme}://{parsed.netloc}".lower():
                continue
            if not url.endswith("/chat/completions"):
                url += "/chat/completions" if parsed.path else "/v1/chat/completions"
            result[identifier] = Reviewer(identifier, model, url, origin, os.getenv(prefix + "API_KEY", ""))
        except ValueError:
            continue
    return result


class Opinion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: Literal["supported", "uncertain", "contradicted"]
    severity: Literal["critical", "high", "medium", "low", "info", "unknown"]
    explanation: str = Field(min_length=1, max_length=1200)
    limitations: str = Field(min_length=1, max_length=800)


def review_input(row):
    # Build anew even when a new field is later added to the operator's private snapshot.
    return {"observations": row["observations"], "evidence_objects": len(row["references"]),
            "scan_verified": "scan" in row["sources"], "hunt_verified": "hunt" in row["sources"],
            "paired_run_selected": row["paired_run_selected"]}


_JSON_FENCE = re.compile(r"^```(?:json)?[ \t]*\r?\n(.*?)\r?\n```$", re.I | re.S)


def _unwrap_json_fence(text: str) -> str:
    stripped = text.strip()
    match = _JSON_FENCE.fullmatch(stripped)
    return match.group(1).strip() if match else stripped


async def independent_review(provider, row):
    instruction = (
        "Assess the strength of this single redacted security evidence record for a report. "
        "Only use the supplied facts. A reference count is not proof. If no paired run "
        "was selected, both run flags are unknown. State limitations and use uncertain "
        "and unknown for insufficient context. Do not give testing instructions. Return only a JSON "
        "object with verdict (supported, uncertain, contradicted), severity (critical, high, "
        "medium, low, info, unknown), explanation and limitations (both nonempty strings)."
    )
    payload = {"model": provider.model, "max_tokens": 650, "messages": [
        {"role": "system", "content": instruction},
        {"role": "user", "content": json.dumps(review_input(row), sort_keys=True)},
    ]}
    headers = {"Authorization": f"Bearer {provider.key}"} if provider.key else {}
    try:
        async with asyncio.timeout(45), httpx.AsyncClient(
            follow_redirects=False, trust_env=False, timeout=40,
        ) as client:
            async with client.stream("POST", provider.url, json=payload, headers=headers) as response:
                response.raise_for_status()
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > 65536:
                        raise ValueError("oversized")
        answer = json.loads(body)["choices"][0]["message"]["content"]
        if not isinstance(answer, str):
            raise ValueError("non-string answer")
        opinion = Opinion.model_validate_json(_unwrap_json_fence(answer)).model_dump()
        for name in ("explanation", "limitations"):
            opinion[name] = re.sub(r"https?://\S+", "[link]", redact_text(
                opinion[name], known_values=[provider.key] if provider.key else []), flags=re.I)
        return opinion
    except (ValueError, TypeError, IndexError, KeyError, httpx.HTTPError, TimeoutError) as exc:
        raise HTTPException(502, "Reviewer unavailable or returned an invalid response. No fallback was used.") from exc
