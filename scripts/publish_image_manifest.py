#!/usr/bin/env python3
"""Publish release indexes without overwriting an immutable version tag.

All registries are checked before any writes. A failed mirror can be resumed
using the same digest artifacts; matching version tags are never republished.
On resume, existing mutable aliases are preserved (even when they differ), so
retrying an older release cannot roll back a newer latest/minor tag. Only missing
aliases are repaired; immutable version mirrors are always completed.
The workflow's cross-workflow concurrency group serializes cooperating writers.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import NamedTuple


class Target(NamedTuple):
    repository: str
    version_ref: str
    tags: tuple[str, ...]


class Plan(NamedTuple):
    target: Target
    sources: tuple[str, ...]
    digest: str
    exists: bool


INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def docker(arguments: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "buildx", "imagetools", *arguments], capture_output=True, check=False
    )


def checked(result: subprocess.CompletedProcess) -> bytes:
    if result.returncode:
        detail = (result.stderr + result.stdout).decode("utf-8", errors="replace")
        raise RuntimeError(f"Buildx failed ({result.returncode}): {detail.strip()}")
    return result.stdout


def intended_digest(output: bytes) -> str:
    # Buildx commands/imagetools/create.go prints Combine's bytes using
    # fmt.Printf("%s\n", dt). util/imagetools/create.go hashes dt before push.
    # Remove ONLY that added LF, preserving JSON whitespace and attestations.
    # https://github.com/docker/buildx/blob/master/commands/imagetools/create.go
    if not output.endswith(b"\n"):
        raise ValueError("Buildx dry-run output is missing its terminal newline")
    manifest = output[:-1]
    value = json.loads(manifest)
    if (
        not isinstance(value, dict)
        or value.get("schemaVersion") != 2
        or value.get("mediaType") not in INDEX_TYPES
        or not isinstance(value.get("manifests"), list)
        or not value["manifests"]
    ):
        raise ValueError("Buildx dry-run did not return a nonempty image index")
    return "sha256:" + hashlib.sha256(manifest).hexdigest()


def missing_manifest(result: subprocess.CompletedProcess, ref: str) -> bool:
    # Fail closed: do not treat denied, HTTP errors, timeouts, missing tools,
    # or arbitrary text containing 'not found' as a missing version manifest.
    message = (result.stderr + result.stdout).decode("utf-8", errors="replace").strip()
    if message.startswith("ERROR: "):
        message = message[len("ERROR: "):]
    canonical = ref if ref.partition("/")[0] == "ghcr.io" else "docker.io/" + ref
    return message in {
        f"{name}: {suffix}"
        for name in (ref, canonical)
        for suffix in ("not found", "manifest unknown", "MANIFEST_UNKNOWN")
    }


def current_digest(ref: str, runner=docker) -> str | None:
    result = runner(["inspect", "--format", "{{json .Manifest}}", ref])
    if result.returncode and missing_manifest(result, ref):
        return None
    value = json.loads(checked(result))
    digest = value.get("digest") if isinstance(value, dict) else None
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ValueError(f"Buildx returned no valid manifest digest for {ref}")
    return digest


def read_digests(directory: Path) -> tuple[str, ...]:
    entries = sorted(directory.iterdir())
    if not entries or any(
        not entry.is_file() or not re.fullmatch(r"[0-9a-f]{64}", entry.name)
        for entry in entries
    ):
        raise ValueError("Digest artifacts must be nonempty SHA-256 filename entries")
    return tuple("sha256:" + entry.name for entry in entries)


def target(repository: str, version: str, metadata: str) -> Target:
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", version):
        raise ValueError("Invalid release version tag")
    version_ref = f"{repository}:{version}"
    tags = json.loads(metadata).get("tags")
    if not isinstance(tags, list) or not tags or any(
        not isinstance(tag, str)
        or not tag.startswith(repository + ":")
        or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag[len(repository) + 1:])
        for tag in tags
    ) or version_ref not in tags:
        raise ValueError(f"Invalid metadata tags for {repository}; version tag required")
    return Target(repository, version_ref, tuple(dict.fromkeys(tags)))


def publish(targets: list[Target], digests: tuple[str, ...], runner=docker) -> None:
    plans = []
    # Complete this preflight for EVERY registry before publishing anywhere.
    for destination in targets:
        sources = tuple(f"{destination.repository}@{digest}" for digest in digests)
        expected = intended_digest(checked(runner(["create", "--dry-run", *sources])))
        actual = current_digest(destination.version_ref, runner)
        if actual is not None and actual != expected:
            raise RuntimeError(
                f"Refusing to overwrite {destination.version_ref}: "
                f"existing {actual}, intended {expected}"
            )
        plans.append(Plan(destination, sources, expected, actual is not None))

    resuming = any(plan.exists for plan in plans)
    alias_plans = []
    for plan in plans:
        aliases = []
        for alias in plan.target.tags:
            if alias == plan.target.version_ref:
                continue
            if resuming:
                actual = current_digest(alias, runner)
                if actual is not None:
                    print(
                        f"Preserving existing alias on resume: {alias} ({actual}); "
                        f"release index is {plan.digest}"
                    )
                    continue
            aliases.append(alias)
        alias_plans.append(aliases)

    for plan, aliases in zip(plans, alias_plans):
        destination = plan.target
        if plan.exists:
            print(f"Keeping matching version {destination.version_ref} ({plan.digest})")
        else:
            checked(runner(["create", "--tag", destination.version_ref, *plan.sources]))
            if current_digest(destination.version_ref, runner) != plan.digest:
                raise RuntimeError(f"Published digest mismatch for {destination.version_ref}")
        # A single immutable index source is copied byte-for-byte by Buildx.
        # Separate aliases let retries repair a failure after the version push,
        # without ever tagging the existing immutable version again.
        if aliases:
            args = ["create"]
            for alias in aliases:
                args.extend(["--tag", alias])
            checked(runner([*args, f"{destination.repository}@{plan.digest}"]))
            for alias in aliases:
                if current_digest(alias, runner) != plan.digest:
                    raise RuntimeError(f"Published digest mismatch for {alias}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, choices=("authorizer", "control"))
    parser.add_argument("--version", required=True)
    parser.add_argument("--digests-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        targets = [
            target(f"tenuo/{args.image}", args.version, os.environ["DOCKER_METADATA_OUTPUT_JSON"]),
            target(f"ghcr.io/tenuo-ai/{args.image}", args.version, os.environ["GHCR_METADATA_OUTPUT_JSON"]),
        ]
        publish(targets, read_digests(args.digests_dir))
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(f"Manifest publication failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
