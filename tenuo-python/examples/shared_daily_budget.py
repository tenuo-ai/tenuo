#!/usr/bin/env python3
"""
Two workers sharing one daily token allowance.

A lead agent may spend 1,000 tokens a day and lets two workers spend up to 700
each. Every call counts against the worker's own allowance and against the
lead's, so together the workers stop at 1,000. At midnight both allowances
start again.

The model is a function in this file and the clock is a variable, so this needs
no API key and does not wait for midnight:

    pip install tenuo httpx
    python shared_daily_budget.py
"""

import json
import logging
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from tenuo import SigningKey, Warrant
from tenuo.budget import TokenMeter, llm_capability
from tenuo.budget_http import metered_client
from tenuo.exceptions import MonotonicityError

MODEL = "demo-model"
INPUT_TOKENS, OUTPUT_TOKENS = 20, 180  # every mocked call uses 200 tokens
DAY = 24 * 3600


def mock_model(request: httpx.Request) -> httpx.Response:
    """Stands in for the provider: same reply shape, fixed usage."""
    output = min(OUTPUT_TOKENS, json.loads(request.content)["max_completion_tokens"])
    usage = {"prompt_tokens": INPUT_TOKENS, "completion_tokens": output, "total_tokens": INPUT_TOKENS + output}
    return httpx.Response(200, json={"choices": [{"message": {"content": "an answer"}}], "usage": usage})


class Team:
    """A lead's warrant and the two narrower ones it delegates."""

    def __init__(self) -> None:
        self.issuer, self.lead_key = SigningKey.generate(), SigningKey.generate()
        self.keys = {"researcher": SigningKey.generate(), "writer": SigningKey.generate()}
        self.lead = (
            Warrant.mint_builder()
            .capability("llm.chat", llm_capability(
                total_tokens=1_000, period="day", max_tokens=OUTPUT_TOKENS, models=[MODEL]))
            .holder(self.lead_key.public_key)
            .ttl(3 * DAY)
            .mint(self.issuer)
        )
        self.workers = {name: self.delegate(name, total_tokens=700, period="day") for name in self.keys}

    def delegate(self, name: str, **budget) -> Warrant:
        return (
            self.lead.grant_builder()
            .capability("llm.chat", llm_capability(max_tokens=OUTPUT_TOKENS, models=[MODEL], **budget))
            .holder(self.keys[name].public_key)
            .ttl(2 * DAY)
            .grant(self.lead_key)
        )

    def client(self, name: str, meter: TokenMeter, model=mock_model) -> httpx.Client:
        """An HTTP client whose model calls spend from this worker's warrant."""
        return metered_client(
            transport=httpx.MockTransport(model),
            warrant=self.workers[name],
            warrant_chain=[self.lead],  # the parent: the call is refused without it, and spends from it too
            signing_key=self.keys[name],
            trusted_roots=[self.issuer.public_key],
            budget_store=meter,
        )


def open_meter(path: Path, clock=time.time) -> TokenMeter:
    """A meter on the shared file. The mocked prompt size is known, so the estimate is exact."""
    return TokenMeter(str(path), clock=clock, input_estimator=lambda request: INPUT_TOKENS)


def ask(client: httpx.Client) -> httpx.Response:
    return client.post(
        "https://provider.example/v1/chat/completions",
        json={"model": MODEL, "messages": [{"role": "user", "content": "Help with the report."}]},
    )


def utc(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def main() -> None:
    team = Team()
    path = Path(tempfile.mkdtemp()) / "budgets.db"

    # DEMO ONLY: the meter asks this clock which day it is. Real code leaves
    # clock= out and gets the system time. Warrant expiry never uses this clock.
    now = [time.time() // DAY * DAY + 22 * 3600]  # today, 22:00 UTC
    meter = open_meter(path, clock=lambda: now[0])

    def totals(name: str) -> str:
        lead, own = meter.status(team.workers[name], [team.lead])
        return f"{name} {own['used']}/{own['limit']}, lead {lead['used']:,}/{lead['limit']:,}"

    def call(name: str) -> None:
        before = totals(name)
        with team.client(name, meter) as client:
            response = ask(client)
        if response.status_code == 200:
            print(f"  allowed  {before}  ->  {totals(name)}")
            return
        print(f"  REFUSED  {before}")
        print(f"           {response.json()['error']['message']}")
        lead = meter.status(team.workers[name], [team.lead])[0]
        print(f"           period={lead['period']!r}, resets_at={utc(lead['resets_at'])}")

    print("1. The lead has 1,000 tokens a day. A worker's share can only be narrower:")
    for change, budget in [
        ("a larger total", {"total_tokens": 1_001, "period": "day"}),
        ("a different period", {"total_tokens": 700, "period": "hour"}),
        ("no period", {"total_tokens": 700}),
    ]:
        try:
            team.delegate("writer", **budget)
        except MonotonicityError as e:
            print(f"  {change}: {type(e).__name__}")
        else:
            raise RuntimeError(f"a worker was given {change}")

    print(f"\n2. Demo clock {utc(now[0])}. Each call uses 200 tokens:")
    for name in ("researcher", "researcher", "researcher", "writer", "writer", "writer"):
        call(name)
    print("  The writer has tokens of its own left, but the lead's day is spent.")

    print("\n3. A new meter on the same file, as after a restart, still sees the totals:")
    meter = open_meter(path, clock=lambda: now[0])
    call("writer")

    now[0] += 3 * 3600
    print(f"\n4. Demo clock {utc(now[0])}, the next day. Same warrants, new allowance:")
    call("writer")
    call("researcher")
    print(f"  The reset did not extend the warrants. The lead's still expires {team.lead.expires_at()}.")

    print("\nThe shared total holds for processes on this machine that open the same file")
    print("and present the lead's warrant. It is not a budget for a fleet of machines.")


if __name__ == "__main__":
    logging.getLogger("tenuo").setLevel(logging.CRITICAL)  # keep the demo output short
    main()
