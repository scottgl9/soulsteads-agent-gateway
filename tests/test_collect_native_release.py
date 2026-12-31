"""Verify strict release collection without rebuilding Gateway."""
from contextlib import chdir
import importlib.util
import io
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/collect-native-release.py"
spec = importlib.util.spec_from_file_location("collector", SCRIPT)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class NativeReleaseTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.matrix = self.root / "matrix"
        self.matrix.mkdir()
        self.output = self.root / "output"
        self.common = {
            "revision": "a" * 40,
            "tree": "b" * 40,
            "cargo_lock_sha256": "c" * 64,
            "event": "workflow_dispatch",
            "ref": "refs/heads/main",
            "run_id": "10",
            "run_attempt": "2",
            "version": "0.2.0",
            "source": {"expected_main_sha": "a" * 40},
            "eligible_for_staging": True,
        }
        for platform, values in collector.MATRIX.items():
            directory = self.artifact(platform)
            directory.mkdir()
            names = collector.package_names(platform, self.common["version"])
            binary = self.fake_binary(platform)
            self.archive(directory / names[0], platform, binary)
            if values[4] is not None:
                self.debian(directory / names[1], values[4], binary)
            for name in names:
                self.sidecar(directory / name)
            collector.write_json(directory / "provenance.json", collector.platform_receipt(self.common, platform))

    def artifact(self, platform):
        return self.matrix / ("gateway-native-2-" + platform)

    def file(self, platform, index=0):
        return self.artifact(platform) / collector.package_names(platform, "0.2.0")[index]

    def fake_binary(self, platform):
        header = bytearray(64)
        if platform.startswith("linux-"):
            header[:7] = b"\x7fELF\x02\x01\x01"
            struct.pack_into("<H", header, 18, 62 if platform == "linux-x86_64" else 183)
        else:
            header[:4] = b"\xcf\xfa\xed\xfe"
            struct.pack_into("<I", header, 4, 0x01000007 if platform == "macos-x86_64" else 0x0100000C)
        return bytes(header)

    def archive(self, path, platform, binary, extra=None):
        with tarfile.open(path, "w:gz") as archive:
            files = {name: name.encode() for name in collector.NOTICE_FILES}
            files[collector.NAME] = binary
            if extra:
                files[extra] = b"fixture"
            for name, data in files.items():
                item = tarfile.TarInfo(f"{collector.NAME}-{platform}/{name}")
                item.mode = 0o755 if name == collector.NAME else 0o644
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))

    def debian(self, path, architecture, binary):
        with tempfile.TemporaryDirectory(dir=self.root) as folder:
            stage = Path(folder)
            (stage / "DEBIAN").mkdir()
            (stage / "DEBIAN").chmod(0o755)
            (stage / "DEBIAN/control").write_text(
                f"Package: {collector.NAME}\nVersion: 0.2.0-1\nArchitecture: {architecture}\n"
                "Maintainer: Fixture <forge@example.invalid>\nDepends: libc6 (>= 2.39)\nDescription: package fixture\n"
            )
            executable = stage / "usr/bin" / collector.NAME
            executable.parent.mkdir(parents=True)
            executable.write_bytes(binary)
            executable.chmod(0o755)
            docs = stage / "usr/share/doc" / collector.NAME
            for name in collector.NOTICE_FILES - {"README.md"}:
                path_in_package = docs / ("copyright" if name == "LICENSE" else name)
                path_in_package.parent.mkdir(parents=True, exist_ok=True)
                path_in_package.write_text(name)
            subprocess.run(["dpkg-deb", "--root-owner-group", "--build", stage, path], check=True, stdout=subprocess.DEVNULL)

    def sidecar(self, path):
        path.with_name(path.name + ".sha256").write_text(f"{collector.sha256(path)}  {path.name}\n")

    def rejected(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            collector.collect(self.matrix, self.output, self.common)
        self.assertFalse(self.output.exists())

    def test_exact_six_files_and_manifest(self):
        result = collector.collect(self.matrix, self.output, self.common)
        self.assertTrue(result["eligible_for_staging"])
        self.assertEqual(result["platforms"]["linux-aarch64"]["glibc"], "2.39")
        self.assertEqual(len(list(self.output.iterdir())), 8)
        subprocess.run(["sha256sum", "-c", "--strict", "SHA256SUMS"], cwd=self.output, check=True, stdout=subprocess.DEVNULL)

    def test_missing_artifact(self):
        self.artifact("macos-arm64").rename(self.root / "missing")
        self.rejected("missing")

    def test_unexpected_artifact(self):
        (self.matrix / "unexpected-platform").mkdir()
        self.rejected("unexpected")

    def test_misnamed_package(self):
        path = self.file("macos-arm64")
        path.rename(path.with_name("wrong-name.tar.gz"))
        self.rejected("missing")

    def test_unexpected_package_file(self):
        (self.artifact("macos-arm64") / "unrequested").write_text("fixture")
        self.rejected("unexpected")

    def test_unexpected_package_contents(self):
        path = self.file("macos-arm64")
        self.archive(path, "macos-arm64", self.fake_binary("macos-arm64"), extra="../unexpected")
        self.sidecar(path)
        self.rejected("Unexpected archive path")

    def test_checksum_mismatch(self):
        path = self.file("macos-arm64")
        with path.open("ab") as stream:
            stream.write(b"changed")
        self.rejected("Invalid checksum")

    def test_provenance_mismatch(self):
        platform = "macos-arm64"
        record = collector.platform_receipt(self.common, platform) | {"run_attempt": "1"}
        collector.write_json(self.artifact(platform) / "provenance.json", record)
        self.rejected("Build provenance mismatch")

    def test_architecture_mismatch(self):
        path = self.file("macos-arm64")
        self.archive(path, "macos-arm64", self.fake_binary("macos-x86_64"))
        self.sidecar(path)
        self.rejected("Incorrect Mach-O machine")

    def test_debian_differs_from_archive(self):
        path = self.file("linux-aarch64", 1)
        self.debian(path, "arm64", self.fake_binary("linux-aarch64") + b"changed")
        self.sidecar(path)
        self.rejected("Debian payload differs")


class WorkflowIdentityTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.revision, self.tree = "a" * 40, "b" * 40
        (self.directory / "Cargo.toml").write_text('[package]\nversion = "0.2.0"\n')
        (self.directory / "Cargo.lock").write_text("fixture")
        self.environment = {
            "GITHUB_SHA": self.revision,
            "GITHUB_RUN_ID": "20",
            "GITHUB_RUN_ATTEMPT": "1",
        }
        self.git = {
            ("rev-parse", "HEAD"): self.revision,
            ("rev-parse", "HEAD^{tree}"): self.tree,
        }

    def read_context(self, event, ref, expected=""):
        environment = self.environment | {
            "GITHUB_EVENT_NAME": event,
            "GITHUB_REF": ref,
            "EXPECTED_MAIN_SHA": expected,
        }
        with (
            chdir(self.directory),
            mock.patch.dict(os.environ, environment, clear=True),
            mock.patch.object(collector, "git", side_effect=lambda *args: self.git[args]),
        ):
            return collector.context()

    def test_exact_manual_main_only_is_stage_eligible(self):
        context = self.read_context("workflow_dispatch", "refs/heads/main", self.revision)
        self.assertTrue(context["eligible_for_staging"])
        self.assertEqual(context["source"], {"expected_main_sha": self.revision})
        for ref, sha in [
            ("refs/tags/v0.2.0", self.revision),
            ("refs/heads/preparation", self.revision),
            ("refs/heads/main", "c" * 40),
            ("refs/heads/main", ""),
        ]:
            with self.subTest(ref=ref, sha=sha), self.assertRaisesRegex(ValueError, "exact expected main"):
                self.read_context("workflow_dispatch", ref, sha)

    def test_other_events_cannot_qualify_even_on_main(self):
        for event in ("pull_request", "push", "release"):
            with self.subTest(event=event), self.assertRaisesRegex(ValueError, "Unsupported event"):
                self.read_context(event, "refs/heads/main", self.revision)

    def test_checkout_must_match_the_workflow_revision(self):
        self.environment["GITHUB_SHA"] = "c" * 40
        with self.assertRaisesRegex(ValueError, "Checkout differs"):
            self.read_context("workflow_dispatch", "refs/heads/main", self.revision)


if __name__ == "__main__":
    unittest.main()
