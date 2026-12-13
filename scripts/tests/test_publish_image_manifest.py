import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    "publish_image_manifest", Path(__file__).resolve().parents[1] / "publish_image_manifest.py"
)
publisher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(publisher)


# Include an attestation: filtering unknown/unknown platforms would change the
# intended digest and lose provenance/SBOM, even if runnable platforms match.
INDEX = json.dumps({
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.index.v1+json",
    "manifests": [
        {"digest": "sha256:" + "a" * 64, "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": "sha256:" + "b" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
        {"digest": "sha256:" + "c" * 64, "platform": {"os": "unknown", "architecture": "unknown"},
         "annotations": {"vnd.docker.reference.type": "attestation-manifest"}},
    ],
}, indent=2).encode()
EXPECTED = "sha256:" + hashlib.sha256(INDEX).hexdigest()
DIGESTS = ("sha256:" + "d" * 64, "sha256:" + "e" * 64)


def targets():
    return [publisher.target(repo, "0.3.6", json.dumps({"tags": [
        f"{repo}:0.3.6", f"{repo}:0.3", f"{repo}:latest"
    ]})) for repo in ("tenuo/authorizer", "ghcr.io/tenuo-ai/authorizer")]


class Registry:
    """A persistent fake registry, allowing failure and retry in one test."""
    def __init__(self):
        self.refs = {}
        self.calls = []
        self.fail_inspect = {}
        self.fail_push = None
        self.dry_output = INDEX + b"\n"

    def __call__(self, args):
        self.calls.append(args)
        if args[0] == "inspect":
            ref = args[-1]
            if ref in self.fail_inspect:
                return subprocess.CompletedProcess(args, 1, b"", self.fail_inspect[ref])
            if ref not in self.refs:
                canonical = ref if ref.partition("/")[0] == "ghcr.io" else "docker.io/" + ref
                return subprocess.CompletedProcess(args, 1, b"", f"ERROR: {canonical}: not found\n".encode())
            return subprocess.CompletedProcess(args, 0, json.dumps({"digest": self.refs[ref]}).encode(), b"")
        if "--dry-run" in args:
            return subprocess.CompletedProcess(args, 0, self.dry_output, b"")
        tags = [args[i + 1] for i, arg in enumerate(args) if arg == "--tag"]
        if self.fail_push in tags:
            return subprocess.CompletedProcess(args, 1, b"", b"ERROR: denied")
        for tag in tags:
            self.refs[tag] = EXPECTED
        return subprocess.CompletedProcess(args, 0, b"", b"")

    @property
    def pushes(self):
        return [call for call in self.calls if call[0] == "create" and "--dry-run" not in call]


class PublishImageManifestTests(unittest.TestCase):
    def test_dry_run_hashes_exact_bytes_removing_only_added_newline(self):
        self.assertEqual(publisher.intended_digest(INDEX + b"\n"), EXPECTED)
        with_whitespace = INDEX + b"\n\n"
        self.assertEqual(
            publisher.intended_digest(with_whitespace + b"\n"),
            "sha256:" + hashlib.sha256(with_whitespace).hexdigest(),
        )
        self.assertNotEqual(publisher.intended_digest(with_whitespace + b"\n"), EXPECTED)

    def test_preflight_both_registries_before_any_push_and_keep_attestations(self):
        registry = Registry()
        publisher.publish(targets(), DIGESTS, registry)
        first_push = next(i for i, call in enumerate(registry.calls) if call in registry.pushes)
        for destination in targets():
            self.assertIn(["inspect", "--format", "{{json .Manifest}}", destination.version_ref], registry.calls[:first_push])
            self.assertIn(["create", "--dry-run", *[f"{destination.repository}@{d}" for d in DIGESTS]], registry.calls[:first_push])
            self.assertEqual(registry.refs[destination.version_ref], EXPECTED)
        self.assertTrue(all("--platform" not in call for call in registry.calls))
        self.assertEqual(len(registry.refs), 6)

    def test_conflict_in_second_registry_causes_no_mutations(self):
        registry = Registry()
        registry.refs[targets()[1].version_ref] = "sha256:" + "f" * 64
        with self.assertRaisesRegex(RuntimeError, "Refusing to overwrite"):
            publisher.publish(targets(), DIGESTS, registry)
        self.assertEqual(registry.pushes, [])

    def test_existing_matching_versions_are_never_retagged(self):
        registry = Registry()
        for destination in targets():
            registry.refs[destination.version_ref] = EXPECTED
        publisher.publish(targets(), DIGESTS, registry)
        self.assertEqual(len(registry.pushes), 2)
        for call in registry.pushes:
            self.assertTrue(call[-1].endswith("@" + EXPECTED))
            for destination in targets():
                self.assertNotIn(destination.version_ref, call)
        self.assertEqual(len(registry.refs), 6)

    def test_resume_after_hub_succeeds_and_ghcr_fails(self):
        registry = Registry()
        registry.fail_push = targets()[1].version_ref
        with self.assertRaisesRegex(RuntimeError, "denied"):
            publisher.publish(targets(), DIGESTS, registry)
        self.assertEqual(registry.refs[targets()[0].version_ref], EXPECTED)
        self.assertNotIn(targets()[1].version_ref, registry.refs)
        registry.calls.clear()
        registry.fail_push = None
        publisher.publish(targets(), DIGESTS, registry)
        self.assertTrue(all(targets()[0].version_ref not in call for call in registry.pushes))
        self.assertTrue(any(targets()[1].version_ref in call for call in registry.pushes))
        self.assertEqual(len(registry.refs), 6)

    def test_resume_after_version_pushed_but_alias_failed(self):
        registry = Registry()
        registry.fail_push = "tenuo/authorizer:latest"
        with self.assertRaises(RuntimeError):
            publisher.publish(targets(), DIGESTS, registry)
        self.assertEqual(registry.refs[targets()[0].version_ref], EXPECTED)
        registry.calls.clear()
        registry.fail_push = None
        publisher.publish(targets(), DIGESTS, registry)
        self.assertTrue(all(targets()[0].version_ref not in call for call in registry.pushes))
        self.assertEqual(len(registry.refs), 6)

    def test_partial_resume_preserves_newer_aliases_in_both_registries(self):
        registry = Registry()
        registry.refs[targets()[0].version_ref] = EXPECTED
        newer = "sha256:" + "f" * 64
        for destination in targets():
            for alias in destination.tags[1:]:
                registry.refs[alias] = newer
        publisher.publish(targets(), DIGESTS, registry)
        self.assertEqual(len(registry.pushes), 1)
        self.assertIn(targets()[1].version_ref, registry.pushes[0])
        for destination in targets():
            self.assertEqual(registry.refs[destination.version_ref], EXPECTED)
            for alias in destination.tags[1:]:
                self.assertEqual(registry.refs[alias], newer)
                self.assertNotIn(alias, registry.pushes[0])

    def test_resume_preserves_existing_alias_and_repairs_missing_alias(self):
        registry = Registry()
        registry.refs[targets()[0].version_ref] = EXPECTED
        existing = "sha256:" + "f" * 64
        registry.refs["tenuo/authorizer:latest"] = existing
        publisher.publish(targets(), DIGESTS, registry)
        self.assertEqual(registry.refs["tenuo/authorizer:latest"], existing)
        self.assertEqual(registry.refs["tenuo/authorizer:0.3"], EXPECTED)
        self.assertEqual(len(registry.refs), 6)

    def test_alias_inspection_failure_on_resume_prevents_all_writes(self):
        registry = Registry()
        registry.refs[targets()[0].version_ref] = EXPECTED
        registry.fail_inspect["ghcr.io/tenuo-ai/authorizer:latest"] = b"ERROR: denied: not found"
        with self.assertRaises(RuntimeError):
            publisher.publish(targets(), DIGESTS, registry)
        self.assertEqual(registry.pushes, [])

    def test_fresh_release_advances_existing_aliases(self):
        registry = Registry()
        for destination in targets():
            for alias in destination.tags[1:]:
                registry.refs[alias] = "sha256:" + "f" * 64
        publisher.publish(targets(), DIGESTS, registry)
        self.assertTrue(all(digest == EXPECTED for digest in registry.refs.values()))

    def test_inspection_errors_fail_closed_before_any_push(self):
        ref = targets()[1].version_ref
        errors = [
            b"ERROR: denied", b"ERROR: denied: manifest unknown", b"ERROR: denied: not found",
            f"ERROR: {ref}: not found\nERROR: unauthorized".encode(),
            b"ERROR: unexpected status: 403 Forbidden", b"ERROR: unexpected status: 500 Internal Server Error",
            b"ERROR: unexpected status: 404 Not Found", b"ERROR: request timed out",
            b"docker: command not found", b"ERROR: DNS lookup: no such host", b"manifest unknown",
        ]
        for error in errors:
            with self.subTest(error=error):
                registry = Registry()
                registry.fail_inspect[ref] = error
                with self.assertRaises(RuntimeError):
                    publisher.publish(targets(), DIGESTS, registry)
                self.assertEqual(registry.pushes, [])

    def test_explicit_missing_manifest_messages_allow_creation(self):
        for suffix in ("not found", "manifest unknown", "MANIFEST_UNKNOWN"):
            with self.subTest(suffix=suffix):
                registry = Registry()
                for destination in targets():
                    registry.fail_inspect[destination.version_ref] = f"ERROR: {destination.version_ref}: {suffix}".encode()
                # Test classification alone: persistent failure must also stop
                # post-publish verification rather than declaring success.
                for destination in targets():
                    self.assertIsNone(publisher.current_digest(destination.version_ref, registry))

    def test_invalid_dry_run_output_fails_before_push(self):
        for output in (b"", INDEX, b"not JSON\n", b"{}\n", b"[]\n", b'{"schemaVersion":2,"manifests":[]}\n'):
            with self.subTest(output=output):
                registry = Registry()
                registry.dry_output = output
                with self.assertRaises(ValueError):
                    publisher.publish(targets(), DIGESTS, registry)
                self.assertEqual(registry.pushes, [])

    def test_second_registry_dry_run_failure_prevents_any_push(self):
        registry = Registry()
        def runner(args):
            if "--dry-run" in args and args[-1].partition("/")[0] == "ghcr.io":
                return subprocess.CompletedProcess(args, 1, b"", b"ERROR: source manifest unavailable")
            return registry(args)
        with self.assertRaisesRegex(RuntimeError, "source manifest unavailable"):
            publisher.publish(targets(), DIGESTS, runner)
        self.assertEqual(registry.pushes, [])

    def test_invalid_inspect_digest_fails_closed(self):
        registry = Registry()
        registry.refs[targets()[0].version_ref] = "not-a-digest"
        with self.assertRaises(ValueError):
            publisher.publish(targets(), DIGESTS, registry)
        self.assertEqual(registry.pushes, [])

    def test_post_publish_digest_is_verified(self):
        registry = Registry()
        def runner(args):
            result = registry(args)
            if args[0] == "create" and "--dry-run" not in args:
                registry.refs[targets()[0].version_ref] = "sha256:" + "f" * 64
            return result
        with self.assertRaisesRegex(RuntimeError, "Published digest mismatch"):
            publisher.publish(targets(), DIGESTS, runner)
        self.assertEqual(len(registry.pushes), 1)

    def test_digest_artifacts_sorted_and_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(ValueError):
                publisher.read_digests(root)
            for digest in reversed(DIGESTS):
                (root / digest.removeprefix("sha256:")).touch()
            self.assertEqual(publisher.read_digests(root), DIGESTS)
            (root / "unexpected").touch()
            with self.assertRaises(ValueError):
                publisher.read_digests(root)

    def test_metadata_requires_version_and_same_repository(self):
        for tags in ([], ["tenuo/authorizer:latest"], ["other/image:0.3.6"], [None], ["tenuo/authorizer:0.3.6", "bad"]):
            with self.subTest(tags=tags), self.assertRaises(ValueError):
                publisher.target("tenuo/authorizer", "0.3.6", json.dumps({"tags": tags}))


if __name__ == "__main__":
    unittest.main()
