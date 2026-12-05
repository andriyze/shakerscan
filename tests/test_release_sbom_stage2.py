"""Stage-two regression tests. Optional pinned-tool tests also run in release CI."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import release_sbom as sbom
from scripts import release_sbom_coverage as coverage
from scripts import release_sbom_stage2 as stage2
from scripts import release_sbom_toolchain as tooling

SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64
INDEX = {"version": "2.4.0", "repository": "andriyze/shakerscan", "source_sha": SHA, "generated_at": "2026-09-21T00:00:00Z"}


def cdx():
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{"type": "library", "bom-ref": "p", "name": "example", "version": "1.0"}],
            "dependencies": [{"ref": "p", "dependsOn": []}]}


def platform_index():
    return {"schemaVersion": 2, "manifests": [
        {"platform": {"os": "linux", "architecture": "amd64"}, "digest": DIGEST},
        {"platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}, "digest": "sha256:" + "c" * 64},
        {"platform": {"os": "linux", "architecture": "arm", "variant": "v7"}, "digest": "sha256:" + "d" * 64},
        {"platform": {"os": "unknown", "architecture": "unknown"}, "digest": "sha256:" + "e" * 64}]}



class Services(unittest.TestCase):
    def test_real_compose_defaults_deduplicate_postgres_keep_profiles(self):
        services = coverage.supporting_images(ROOT / "docker-compose.release.yml", sbom.load_json(ROOT / "install/release-images.json"))
        self.assertEqual(len(services), 5)
        self.assertEqual(sum(len(x["deployments"]) for x in services), 5)
        postgres = next(x for x in services if x["image"] == "service-postgres")
        self.assertEqual(len(postgres["deployments"]), 1)
        minio = next(x for x in services if x["image"] == "service-minio")
        self.assertEqual(minio["deployments"][0]["profiles"], ["artifacts"])

    def test_defaults_ignore_environment(self):
        with patch.dict(os.environ, {"POSTGRES_IMAGE": "evil:latest"}):
            self.assertEqual(coverage.default_image("${POSTGRES_IMAGE:-postgres@" + DIGEST + "}")[0], "postgres@" + DIGEST)

    def test_unsupported_interpolation_fails(self):
        for text in ("${IMAGE}", "${IMAGE:-${OTHER}}", "repo:$TAG"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                coverage.default_image(text)

    def test_mutable_services_fail(self):
        for text in ("postgres:16", "quay.io/minio/minio:latest", "repo@sha256:bad"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                coverage.canonical_image(text)

    def test_canonical_digest_removes_tag(self):
        self.assertEqual(coverage.canonical_image("redis:7@" + DIGEST), ("docker.io/library/redis", DIGEST))

    def test_duplicate_compose_keys_fail(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / "compose.yml"
            path.write_text("services:\n  redis:\n    image: redis@" + DIGEST + "\n    image: redis@" + DIGEST + "\n")
            with self.assertRaisesRegex(ValueError, "duplicate"):
                coverage.supporting_images(path, {"images": []})

    def test_upstream_extra_architectures_allowed(self):
        self.assertEqual(set(coverage.service_platforms(platform_index())), set(coverage.PLATFORMS))

    def test_missing_arch_fails(self):
        data = platform_index(); data["manifests"].pop(1)
        with self.assertRaisesRegex(ValueError, "amd64 and arm64"):
            coverage.service_platforms(data)

    def test_duplicate_arch_fails(self):
        data = platform_index(); data["manifests"].append(data["manifests"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            coverage.service_platforms(data)


class Coverage(unittest.TestCase):
    def test_real_build_lock_inputs_have_separate_scope(self):
        spdx, document, inputs = stage2.build_input_documents(ROOT, INDEX)
        sbom.validate_spdx(spdx); coverage.validate_cdx(document)
        self.assertGreater(len(spdx["packages"]), 100)
        self.assertEqual(len(inputs), 2)
        self.assertIn("not-runtime", document["metadata"]["component"]["properties"][0]["value"])
        self.assertTrue(all("checksums" not in p for p in spdx["packages"]))
        self.assertEqual(coverage.spdx_purls(spdx), coverage.cdx_purls(document))

    def test_direct_hashed_wheel_has_exact_version(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / "requirements.lock"
            path.write_text(
                "torch @ https://download.pytorch.org/whl/cpu/torch-2.13.0%2Bcpu-cp312-cp312-linux_x86_64.whl"
                "#sha256=" + "a" * 64 + "\n",
                encoding="utf-8",
            )
            self.assertEqual(coverage.python_pins(path)["torch"], "2.13.0+cpu")

    def test_unpinned_python_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / "requirements.lock"; path.write_text("requests>=2\n")
            with self.assertRaisesRegex(ValueError, "unpinned"):
                coverage.python_pins(path)

    def test_direct_wheel_without_hash_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / "requirements.lock"; path.write_text("thing @ https://example.test/thing-1-py3-none-any.whl\n")
            with self.assertRaisesRegex(ValueError, "pin"):
                coverage.python_pins(path)

    def test_npm_scoped_and_duplicate_versions_retained(self):
        lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/@a/b": {"version": "1"},
                "node_modules/a/node_modules/@a/b": {"version": "2"}}}
        self.assertEqual(coverage.npm_pins(lock), {"@a/b": {"1", "2"}})

    def test_npm_workspace_not_silently_resolved(self):
        with self.assertRaises(ValueError):
            coverage.npm_pins({"lockfileVersion": 3, "packages": {"node_modules/a": {"link": True}}})

    def test_native_subject_binding(self):
        native = {"source": {"type": "image", "metadata": {"manifestDigest": DIGEST, "architecture": "amd64", "os": "linux"}}, "artifacts": [{"name": "p"}]}
        coverage.validate_native_source(native, "repo@" + DIGEST, "linux/amd64")
        with self.assertRaisesRegex(ValueError, "platform"):
            coverage.validate_native_source(native, "repo@" + DIGEST, "linux/arm64")
        with self.assertRaisesRegex(ValueError, "manifest"):
            coverage.validate_native_source(native, "repo@sha256:" + "e" * 64, "linux/amd64")

    def test_missing_os_packages_is_not_success(self):
        with self.assertRaisesRegex(ValueError, "OS-package"):
            coverage.coverage_report("service-redis", {"artifacts": [{"type": "go-module"}]}, ROOT)

    def test_lock_metadata_not_treated_as_installed(self):
        packages = [{"type": "deb"}] + [{"type": "python", "name": n, "version": v, "locations": [{"path": "/app/requirements.lock"}]} for n, v in coverage.python_pins(ROOT / "scanner/requirements.lock").items()]
        with self.assertRaisesRegex(ValueError, "installed Python"):
            coverage.coverage_report("scanner", {"artifacts": packages}, ROOT)

    def test_python_complete_but_go_missing_fails(self):
        packages = [{"type": "deb"}] + [{"type": "python", "name": n, "version": v, "locations": [{"path": "/usr/local/lib/python3.12/site-packages/" + n + ".dist-info/METADATA"}]} for n, v in coverage.python_pins(ROOT / "scanner/requirements.lock").items()]
        with self.assertRaisesRegex(ValueError, "Go dependency"):
            coverage.coverage_report("scanner", {"artifacts": packages}, ROOT)

    def test_ui_minified_uncertainty_is_preserved(self):
        pins = coverage.npm_pins(sbom.load_json(ROOT / "ui/package-lock.json"))
        packages = [{"type": "apk"}] + [{"type": "npm", "name": n, "version": sorted(pins[n])[0], "locations": [{"path": "/app/node_modules/" + n + "/package.json"}]} for n in ("next", "react", "react-dom")]
        report = coverage.coverage_report("ui", {"artifacts": packages}, ROOT)
        self.assertTrue(report["unattributed_lock_components"])
        self.assertIn("not classified as absent", report["limitations"][-1])

    def test_cyclonedx_bad_references_fail(self):
        data = cdx(); data["dependencies"][0]["dependsOn"] = ["missing"]
        with self.assertRaisesRegex(ValueError, "dangling"):
            coverage.validate_cdx(data)

    def test_cyclonedx_duplicate_refs_fail(self):
        data = cdx(); data["components"] *= 2
        with self.assertRaisesRegex(ValueError, "duplicate"):
            coverage.validate_cdx(data)


class ExtensionIntegrity(unittest.TestCase):
    def fixture(self, directory):
        index = {**INDEX, "kind": "client", "coverage": {"stage": 2}, "files": {}, "artifacts": [],
                 "extension": {"schema_version": stage2.EXTENSION, "source_inputs": stage2.PLAN,
                               "coverage_report": stage2.REPORT, "toolchain": {"syft_version": "1.52.0", "schema_git_blobs": {"a": "b"}}, "catalogs": []}}
        values = {stage2.PLAN: {"kind": "client", "source_sha": SHA},
                  stage2.REPORT: {"schema_version": stage2.EXTENSION, "status": "pass"}}
        for distribution in ("wheel", "sdist"):
            name = distribution + ".cdx.json"
            values[name] = cdx()
            index["extension"]["catalogs"].append({"scope": "client-archive-files", "distribution": distribution,
                "cyclonedx": name, "cyclonedx_sha256": sbom.sha256(sbom.json_bytes(values[name]))})
        for name, value in values.items():
            (directory / name).write_bytes(sbom.json_bytes(value))
            index["files"][name] = sbom.sha256(sbom.json_bytes(value))
        return index

    def test_complete_extension(self):
        with tempfile.TemporaryDirectory() as t:
            directory = Path(t); index = self.fixture(directory)
            self.assertEqual(stage2.verify_extension(directory, index), set())

    def test_missing_conversion_fails(self):
        with tempfile.TemporaryDirectory() as t:
            directory = Path(t); index = self.fixture(directory)
            index["extension"]["catalogs"].pop()
            with self.assertRaisesRegex(ValueError, "unindexed"):
                stage2.verify_extension(directory, index)

    def test_wrong_source_fails(self):
        with tempfile.TemporaryDirectory() as t:
            directory = Path(t); index = self.fixture(directory)
            index["source_sha"] = "b" * 40
            with self.assertRaisesRegex(ValueError, "source mismatch"):
                stage2.verify_extension(directory, index)

    def test_conversion_hash_binding_fails(self):
        with tempfile.TemporaryDirectory() as t:
            directory = Path(t); index = self.fixture(directory)
            index["extension"]["catalogs"][0]["cyclonedx_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "hash binding"):
                stage2.verify_extension(directory, index)

    def with_extra(self, directory, *, convert=True, plan_inputs=True):
        index = self.fixture(directory)
        extra = {"extra": "record", "scope": sbom.EXTRA_SCOPE, "requires": ["playwright>=1.44"],
                 "input": "client/requirements/record.txt", "input_sha256": "1" * 64,
                 "lock": "client/requirements/record.lock", "lock_sha256": "2" * 64}
        index["extras"] = [extra]
        if convert:
            name = "extra-record.cdx.json"
            (directory / name).write_bytes(sbom.json_bytes(cdx()))
            index["files"][name] = sbom.sha256(sbom.json_bytes(cdx()))
            index["extension"]["catalogs"].append({"scope": sbom.EXTRA_SCOPE, "extra": "record", "cyclonedx": name,
                                                   "cyclonedx_sha256": index["files"][name]})
        plan = {"kind": "client", "source_sha": SHA, "inputs": [
            {"path": extra["input"], "sha256": extra["input_sha256"], "kind": "python-requirements"},
            {"path": extra["lock"], "sha256": extra["lock_sha256"], "kind": "python-lock"}] if plan_inputs else []}
        (directory / stage2.PLAN).write_bytes(sbom.json_bytes(plan))
        index["files"][stage2.PLAN] = sbom.sha256(sbom.json_bytes(plan))
        return index

    def test_an_optional_extra_needs_its_conversion_and_lock_inputs(self):
        with tempfile.TemporaryDirectory() as t:
            directory = Path(t)
            stage2.verify_extension(directory, self.with_extra(directory))
        with tempfile.TemporaryDirectory() as t:
            directory = Path(t)
            with self.assertRaisesRegex(ValueError, "missing client CycloneDX conversion"):
                stage2.verify_extension(directory, self.with_extra(directory, convert=False))
        with tempfile.TemporaryDirectory() as t:
            directory = Path(t)
            with self.assertRaisesRegex(ValueError, "extra inputs differ"):
                stage2.verify_extension(directory, self.with_extra(directory, plan_inputs=False))

    def test_extra_mapping_keeps_every_locked_identity(self):
        sys.path.insert(0, str(ROOT / "tests"))
        from test_release_sbom import RECORD_LOCK, VERSION, CREATED
        lock = {"input_path": "client/requirements/record.txt", "input": b"playwright>=1.44\n",
                "lock_path": "client/requirements/record.lock", "lock": RECORD_LOCK.encode()}
        document, _ = sbom.extra_document("record", ["playwright>=1.44"], lock, VERSION, SHA, "andriyze/shakerscan", CREATED)
        converted = stage2.extra_cdx(document, "record")
        coverage.validate_cdx(converted)
        self.assertEqual(coverage.spdx_purls(document), coverage.cdx_purls(converted))
        self.assertEqual({c["scope"] for c in converted["components"]}, {"optional"})

    def test_source_checkout_must_be_clean_and_exact(self):
        with patch.object(stage2.subprocess, "check_output", side_effect=["b" * 40]):
            with self.assertRaisesRegex(ValueError, "differs"):
                stage2.source_identity(ROOT, SHA)
        with patch.object(stage2.subprocess, "check_output", side_effect=[SHA, " M scanner/Dockerfile"]):
            with self.assertRaisesRegex(ValueError, "modified"):
                stage2.source_identity(ROOT, SHA)


class FakeToolchain:
    """Stands in for pinned Syft and the schemas: every scan returns a valid fixture catalog."""
    receipt = {"syft_version": "1.52.0", "schema_git_blobs": {"spdx": "fixture"}}

    def __init__(self, _directory):
        pass

    def validate(self, _document):
        pass

    def scan(self, source, _work):
        document = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "dataLicense": "CC0-1.0",
                    "name": source, "documentNamespace": "https://example.test/" + sbom.sha256(source.encode()),
                    "creationInfo": {"created": INDEX["generated_at"], "creators": ["Tool: syft-fixture"]},
                    "packages": [{"SPDXID": "SPDXRef-p", "name": "example", "versionInfo": "1.0", "downloadLocation": "NOASSERTION"}],
                    "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-p"}]}
        return {"source": source}, document, cdx()


class EngineExpansion(unittest.TestCase):
    """Stage two of an engine bundle, with the cataloger and the registry replaced by fixtures."""

    def stage_one(self, root):
        inventory = json.loads((ROOT / "install/release-images.json").read_text())
        images = {image["key"]: "sha256:" + format(number, "064x") for number, image in enumerate(inventory["images"], start=1)}
        receipt = {"schema_version": "shakerscan-release-candidate/v1", "version": INDEX["version"], "candidate_sha": SHA,
                   "images": images, "provenance": {"verified": True}}
        buildkit = FakeToolchain(None).scan("buildkit", None)[1]

        def inspect(args):
            if args[-1] == "--raw":
                manifests = []
                for arch, char in (("amd64", "c"), ("arm64", "d")):
                    digest = "sha256:" + char * 64
                    manifests.append({"platform": {"os": "linux", "architecture": arch}, "digest": digest})
                    manifests.append({"platform": {"os": "unknown", "architecture": "unknown"}, "digest": "sha256:" + "e" * 64,
                                      "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                                                      "vnd.docker.reference.digest": digest}})
                return {"schemaVersion": 2, "manifests": manifests}
            return {platform: {"SPDX": copy.deepcopy(buildkit)} for platform in sbom.PLATFORMS}

        documents, artifacts = sbom.engine_documents(receipt, inventory, INDEX["version"], SHA, inspect=inspect,
                                                     uncertified_candidate=True)
        output = root / "stage-one"
        sbom.write_bundle(output, documents, artifacts, kind="engine", version=INDEX["version"], source_sha=SHA,
                          repository=INDEX["repository"], created=INDEX["generated_at"], generator_source_sha=SHA)
        return output, receipt

    def expand(self, root):
        stage_one, receipt = self.stage_one(root)
        platforms = {"linux/amd64": "sha256:" + "1" * 64, "linux/arm64": "sha256:" + "2" * 64}
        with patch.object(stage2, "Toolchain", FakeToolchain), \
                patch.object(stage2, "source_identity", lambda *_: None), \
                patch.object(stage2, "supporting_service_platforms", lambda _service: dict(platforms)), \
                patch.object(stage2.coverage, "validate_native_source", lambda *_: None), \
                patch.object(stage2.coverage, "coverage_report", lambda image, _native, _root: {"image": image}):
            stage2.enhance(stage_one, ROOT, root, root / "release-sbom")
        return stage_one, root / "release-sbom", receipt

    def reseal(self, directory, index):
        (directory / sbom.INDEX).write_bytes(sbom.json_bytes(index))
        hashes = {**index["files"], sbom.INDEX: sbom.sha256((directory / sbom.INDEX).read_bytes())}
        (directory / sbom.SUMS).write_text("".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())))

    def test_buildkit_image_catalogs_stay_in_the_registry_and_are_hash_bound(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            stage_one, expanded, receipt = self.expand(root)
            before = json.loads((stage_one / sbom.INDEX).read_text())
            index = sbom.verify_bundle(expanded)
            self.assertEqual(index["extension"]["buildkit_catalogs"], sbom.REGISTRY_CATALOG)
            buildkit_files = {artifact["sbom"] for artifact in before["artifacts"]}
            self.assertEqual(len(buildkit_files), 6)
            self.assertFalse(buildkit_files & {path.name for path in expanded.iterdir()})
            self.assertFalse(buildkit_files & set(index["files"]))
            for old, new in zip(before["artifacts"], index["artifacts"]):
                self.assertNotIn("sbom", new)
                self.assertEqual(new["sbom_location"], sbom.REGISTRY_CATALOG)
                self.assertEqual(new["sbom_sha256"], old["sbom_sha256"])
            runtime = {(c["image"], c["platform"]) for c in index["extension"]["catalogs"] if c["scope"] == "first-party-runtime"}
            self.assertEqual(runtime, {(a["image"], a["platform"]) for a in index["artifacts"]})
            self.assertTrue(all((expanded / c["spdx"]).is_file() and (expanded / c["cyclonedx"]).is_file()
                                for c in index["extension"]["catalogs"] if "spdx" in c))
            receipt = dict(receipt, schema_version="shakerscan-release-candidate/v2",
                           certification={"status": "pass", "source_sha": SHA, "images": dict(receipt["images"])})
            sbom.bind_receipt(index, receipt)
            archive = root / "out" / sbom.archive_name(INDEX["version"])
            sbom.write_archive(expanded, archive)
            self.assertEqual(sbom.verify_archive(archive, receipt=receipt)["source_sha"], SHA)

    def test_the_archive_holds_every_file_a_release_used_to_attach_loose(self):
        """Releases attach only the archive, its .sha256 and its .sigstore.json. Every SPDX and
        CycloneDX catalog and every sbom-* file of an expanded engine bundle, with the index
        signature, is inside it, and extracting it yields a directory `verify --directory` and
        the receipt binding accept."""
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            _, expanded, receipt = self.expand(root)
            (expanded / sbom.BUNDLE).write_text('{"fixture": "signature"}')
            loose = {path.name for path in expanded.iterdir()}
            self.assertTrue({"sbom-index.json", "sbom-index.sigstore.json", "sbom-SHA256SUMS", "sbom-source-inputs.json",
                             "sbom-coverage.json", "sbom-README.md"} <= loose)
            self.assertTrue(any(name.endswith(".spdx.json") for name in loose))
            self.assertTrue(any(name.endswith(".cdx.json") for name in loose))
            archive = root / "out" / sbom.archive_name(INDEX["version"])
            digest = sbom.write_archive(expanded, archive)
            self.assertEqual(sorted(path.name for path in archive.parent.iterdir()),
                             [archive.name, archive.name + ".sha256"])
            self.assertEqual((archive.parent / (archive.name + ".sha256")).read_text(), f"{digest}  {archive.name}\n")
            self.assertEqual(sbom.sha256(archive.read_bytes()), digest)
            extracted = root / "extracted"
            extracted.mkdir()
            with tarfile.open(archive, "r:gz") as bundle:
                self.assertEqual({member.name for member in bundle.getmembers()}, loose)
                for member in bundle.getmembers():
                    (extracted / member.name).write_bytes(bundle.extractfile(member).read())
            for name in loose:
                self.assertEqual((extracted / name).read_bytes(), (expanded / name).read_bytes(), name)
            receipt = dict(receipt, schema_version="shakerscan-release-candidate/v2",
                           certification={"status": "pass", "source_sha": SHA, "images": dict(receipt["images"])})
            sbom.bind_receipt(sbom.verify_bundle(extracted), receipt)

    def test_a_registry_catalog_entry_must_say_so_and_keep_its_hash(self):
        for mutate, message in ((lambda a: a.pop("sbom_location"), "location differs"),
                                (lambda a: a.update(sbom="shakerscan-2.4.0-api-linux-amd64.spdx.json"), "location differs"),
                                (lambda a: a.update(sbom_sha256="0"), "registry catalog hash")):
            with tempfile.TemporaryDirectory() as t, self.subTest(message):
                _, expanded, _ = self.expand(Path(t))
                index = json.loads((expanded / sbom.INDEX).read_text())
                mutate(index["artifacts"][0])
                self.reseal(expanded, index)
                with self.assertRaisesRegex(ValueError, message):
                    sbom.verify_bundle(expanded)

    def test_a_missing_runtime_catalog_is_not_hidden_by_the_registry_location(self):
        with tempfile.TemporaryDirectory() as t:
            _, expanded, _ = self.expand(Path(t))
            index = json.loads((expanded / sbom.INDEX).read_text())
            catalog = next(c for c in index["extension"]["catalogs"] if c["scope"] == "first-party-runtime")
            index["extension"]["catalogs"].remove(catalog)
            for name in (catalog["spdx"], catalog["cyclonedx"]):
                (expanded / name).unlink()
                del index["files"][name]
            self.reseal(expanded, index)
            with self.assertRaisesRegex(ValueError, "missing first-party"):
                sbom.verify_bundle(expanded)


class Pipeline(unittest.TestCase):
    def test_stage_two_precedes_attestation(self):
        text = (ROOT / ".github/workflows/publish-client.yml").read_text()
        self.assertLess(text.index("release_sbom_stage2.py"), text.index("Attest client SBOM index"))
        self.assertIn("./.github/actions/sbom-tools", text)
        # The engine expands in the candidate run; promotion signs only a stage-two index.
        candidate = (ROOT / ".github/workflows/release-candidate.yml").read_text()
        self.assertIn("release_sbom_stage2.py", candidate)
        self.assertIn("./.github/actions/sbom-tools", candidate)
        promotion = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertNotIn("release_sbom_stage2.py", promotion)
        self.assertLess(promotion.index("test \"$(jq -r '.coverage.stage' release-sbom/sbom-index.json)\" = 2"),
                        promotion.index("Attest release SBOM index"))

    def test_expansion_does_not_rebuild_images(self):
        text = (ROOT / "scripts/release_sbom_stage2.py").read_text()
        self.assertNotIn('"docker", "run"', text)
        self.assertNotIn('"docker", "build"', text)
        self.assertIn('"registry:" + reference', text)

    def test_signed_bundle_is_not_rewritten(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t); (root / sbom.BUNDLE).write_text("signed")
            with self.assertRaisesRegex(ValueError, "signed"):
                stage2.enhance(root, ROOT, root, root / "new")


@unittest.skipUnless(os.environ.get("SHAKERSCAN_SBOM_TOOLS"), "pinned schemas/cataloger available in release CI")
class OfficialSchemas(unittest.TestCase):
    def test_client_mapping_keeps_duplicate_content_file_names(self):
        tool = tooling.Toolchain(Path(os.environ["SHAKERSCAN_SBOM_TOOLS"]))
        with tempfile.TemporaryDirectory() as t:
            # Same contents in distinct paths must not cause hash-based identity collapse.
            root = Path(t)
            sys.path.insert(0, str(ROOT / "tests"))
            from test_release_sbom import make_client, VERSION, CREATED
            make_client(root)
            document, _, _ = sbom.client_document(next(root.glob("*.whl")), VERSION, SHA, "andriyze/shakerscan", CREATED)
            cdx_doc = stage2.client_cdx(document)
            self.assertEqual({f["fileName"] for f in document["files"]}, {c["name"] for c in cdx_doc["components"]})
            self.assertEqual(len(document["files"]), len(cdx_doc["components"]))
            tool.validate(cdx_doc)

    def test_extra_resolution_validates_offline(self):
        tool = tooling.Toolchain(Path(os.environ["SHAKERSCAN_SBOM_TOOLS"]))
        sys.path.insert(0, str(ROOT / "tests"))
        from test_release_sbom import RECORD_LOCK, VERSION, CREATED
        lock = {"input_path": "client/requirements/record.txt", "input": b"playwright>=1.44\n",
                "lock_path": "client/requirements/record.lock", "lock": RECORD_LOCK.encode()}
        document, _ = sbom.extra_document("record", ["playwright>=1.44"], lock, VERSION, SHA, "andriyze/shakerscan", CREATED)
        tool.validate(document)
        tool.validate(stage2.extra_cdx(document, "record"))

    def test_build_inputs_validate_offline(self):
        tool = tooling.Toolchain(Path(os.environ["SHAKERSCAN_SBOM_TOOLS"]))
        spdx, document, _ = stage2.build_input_documents(ROOT, INDEX)
        tool.validate(spdx); tool.validate(document)
        document = cdx(); document["components"][0]["type"] = "not-a-schema-type"
        with self.assertRaises(Exception):
            tool.validate(document)


if __name__ == "__main__":
    unittest.main()
