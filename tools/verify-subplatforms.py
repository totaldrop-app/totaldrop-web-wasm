#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""CI verifier for isolated `subplatforms/<format>/<arch>/` units in `totaldrop-web-wasm` (ADR 0020)."""

from __future__ import annotations

import hashlib
import io
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_REPO = "totaldrop-web-wasm"
EXPECTED_PLATFORM = "web"
EXPECTED_UNITS = 2


def _write_test_tar_gz(tar_path: Path, members: list[tuple[str, bytes]]) -> None:
    with tarfile.open(tar_path, "w:gz") as tf:
        for name, content in members:
            info = tarfile.TarInfo(name=name)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))


def _write_sha256sums(out_dir: Path, artifact_name: str) -> None:
    digest = hashlib.sha256((out_dir / artifact_name).read_bytes()).hexdigest()
    (out_dir / "SHA256SUMS").write_text(f"{digest}  {artifact_name}\n", encoding="utf-8")


def main() -> int:
    sub_root = REPO_ROOT / "subplatforms"
    if not sub_root.is_dir():
        print(f"error: missing {sub_root}", file=sys.stderr)
        return 1

    ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "if: ${{ !cancelled() }}" in ci_yml, "ci.yml gate must use if: ${{ !cancelled() }}"
    assert "if: always()" not in ci_yml, "ci.yml gate must not use if: always()"

    recipes = sorted(sub_root.glob("*/*/RECIPE.toml"))
    if len(recipes) != EXPECTED_UNITS:
        print(
            f"error: expected {EXPECTED_UNITS} subplatform units in {EXPECTED_REPO}, found {len(recipes)}",
            file=sys.stderr,
        )
        return 1

    has_dash = shutil.which("dash") is not None
    portable_tested = 0

    for recipe_path in recipes:
        unit_dir = recipe_path.parent
        fmt = unit_dir.parent.name
        arch = unit_dir.name
        data = tomllib.loads(recipe_path.read_text(encoding="utf-8"))

        expected_unit_id = f"{EXPECTED_PLATFORM}-{fmt}-{arch}"
        assert data["unit_id"] == expected_unit_id, f"unit_id mismatch in {recipe_path}"
        assert data["repository"] == EXPECTED_REPO, f"repository mismatch in {recipe_path}"
        assert data["platform"] == EXPECTED_PLATFORM
        assert data["format"] == fmt
        assert data["arch"] == arch
        assert data["reproducible"] is True
        assert data["provenance"] == "sigstore-oidc"
        assert data["checksums_file"] == "SHA256SUMS"
        assert data["l10n_locales"] == 35

        workflow = REPO_ROOT / data["workflow"]
        if not workflow.is_file():
            print(f"error: missing workflow {workflow}", file=sys.stderr)
            return 1
        wf_text = workflow.read_text(encoding="utf-8")
        for forbidden in (
            r"id-token:\s*write",
            r"attestations:\s*write",
            r"actions/attest-build-provenance",
            r"^\s*tags:",
        ):
            assert not re.search(forbidden, wf_text, re.MULTILINE), (
                f"shelved workflow {workflow} must not contain {forbidden!r}"
            )

        build_text = (unit_dir / "build.sh").read_text(encoding="utf-8")
        assert 'bash "$DELEGATE"' in build_text, f"{unit_dir / 'build.sh'} must invoke bash delegate"
        assert not re.search(r'(?m)^\s*sh\s+"\$DELEGATE"', build_text), (
            f"{unit_dir / 'build.sh'} must not run bash delegate under sh"
        )

        build_rel = (unit_dir / "build.sh").relative_to(REPO_ROOT).as_posix()
        verify_rel = (unit_dir / "verify.sh").relative_to(REPO_ROOT).as_posix()
        for rel_script in (build_rel, verify_rel):
            subprocess.run(["sh", "-n", rel_script], cwd=REPO_ROOT, check=True)
            if has_dash:
                subprocess.run(["dash", "-n", rel_script], cwd=REPO_ROOT, check=True)

        subprocess.run(["sh", build_rel, "--check-recipe"], cwd=REPO_ROOT, check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["sh", verify_rel, "--check-recipe"], cwd=REPO_ROOT, check=True, stdout=subprocess.DEVNULL)

        # End-to-end staged archive build + negative security tests on portable tar.gz units
        if fmt in ("tar-gz", "static-tar-gz", "wasm32-simd128", "wasm32-baseline") and shutil.which("tar") and shutil.which("sha256sum"):
            artifact_name = data["artifact_name"]
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                stage_in = tmp_path / "stage"
                out_dir = tmp_path / "out"
                stage_in.mkdir()
                (stage_in / "totaldrop").write_bytes(b"#!/bin/sh\necho totaldrop\n")
                (stage_in / "totaldrop.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")
                subprocess.run(
                    ["sh", build_rel, "--package-staged", stage_in.as_posix(), out_dir.as_posix()],
                    cwd=REPO_ROOT,
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
                subprocess.run(
                    ["sh", verify_rel, out_dir.as_posix()],
                    cwd=REPO_ROOT,
                    check=True,
                    stdout=subprocess.DEVNULL,
                )

                # Negative test 1: build.sh must refuse metadata-only staging with no .wasm binary.
                empty_stage = tmp_path / "empty-stage"
                empty_out = tmp_path / "empty-out"
                empty_stage.mkdir()
                (empty_stage / "SOURCE_COMMIT.txt").write_text("unit=test\n", encoding="utf-8")
                res = subprocess.run(
                    ["sh", build_rel, "--package-staged", empty_stage.as_posix(), empty_out.as_posix()],
                    cwd=REPO_ROOT,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                assert res.returncode != 0, f"{build_rel} accepted staging without any .wasm binary"

                # Negative test 2: verify.sh must reject an archive lacking wasm/*.wasm.
                no_wasm_dir = tmp_path / "no-wasm"
                no_wasm_dir.mkdir()
                _write_test_tar_gz(
                    no_wasm_dir / artifact_name,
                    [("pkg/LICENSES/GPL-3.0-or-later.txt", b"license\n")],
                )
                _write_sha256sums(no_wasm_dir, artifact_name)
                res = subprocess.run(
                    ["sh", verify_rel, no_wasm_dir.as_posix()],
                    cwd=REPO_ROOT,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                assert res.returncode != 0, f"{verify_rel} accepted archive missing wasm/*.wasm"

                # Negative test 3: verify.sh must reject multiline tar-slip entries (benign first line).
                for bad_member in ("/etc/passwd", "pkg/../../evil", "pkg/.."):
                    slip_dir = tmp_path / f"slip-{hashlib.sha256(bad_member.encode()).hexdigest()[:8]}"
                    slip_dir.mkdir()
                    _write_test_tar_gz(
                        slip_dir / artifact_name,
                        [
                            ("pkg/LICENSES/GPL-3.0-or-later.txt", b"license\n"),
                            ("pkg/wasm/totaldrop.wasm", b"\x00asm\x01\x00\x00\x00"),
                            (bad_member, b"bad\n"),
                        ],
                    )
                    _write_sha256sums(slip_dir, artifact_name)
                    res = subprocess.run(
                        ["sh", verify_rel, slip_dir.as_posix()],
                        cwd=REPO_ROOT,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    assert res.returncode != 0, f"{verify_rel} failed to reject tar-slip member {bad_member!r}"

                portable_tested += 1

    print(
        f"subplatforms OK ({EXPECTED_REPO}): {len(recipes)}/{EXPECTED_UNITS} isolated units verified "
        f"(portable archive smoke & security tests={portable_tested})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
