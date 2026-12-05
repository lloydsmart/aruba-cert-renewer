"""Exercise the production publisher's shell steps against a loopback registry."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/publish-container.yml"


def workflow_step(name: str, *, job: str | None = None) -> str:
    workflow = WORKFLOW.read_text()
    if job is not None:
        _, workflow = workflow.split(f"\n  {job}:\n")
        workflow = re.split(r"\n  [\w-]+:\n", workflow, maxsplit=1)[0]
    _, step = workflow.split(f"      - name: {name}\n")
    step = re.split(r"\n(?:      - name:|  [a-z_]+:\n)", step, maxsplit=1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


def expect(actual: str, expected: str, context: str) -> None:
    if actual != expected:
        raise AssertionError(f"{context}: expected {expected}, got {actual}")


def verify_published_layers(manifest: bytes, digest: str, diff_ids: list[str]) -> None:
    expect("sha256:" + hashlib.sha256(manifest).hexdigest(), digest, "new RC alias")
    layers = json.loads(manifest)["layers"]
    media_types = set()
    raw_count = 0
    for position, (layer, diff_id) in enumerate(zip(layers, diff_ids, strict=True)):
        media_type = layer["mediaType"]
        media_types.add(media_type)
        if media_type in {
            "application/vnd.docker.image.rootfs.diff.tar",
            "application/vnd.oci.image.layer.v1.tar",
        }:
            expect(layer["digest"], diff_id, f"raw layer {position} diff ID")
            raw_count += 1
    print(
        f"Initial publication manifest={digest} raw_layers={raw_count}/{len(layers)} "
        f"media_types={','.join(sorted(media_types))}",
        flush=True,
    )
    if raw_count == 0:
        raise AssertionError(
            "Initial publication must exercise an uncompressed tar layer"
        )


def exercise(port: int, directory: Path, archive_hash: str, commit: str) -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    from release_candidate import EXPECTED_CANDIDATE_IMAGE, inspect_archive

    archive = directory / "release-candidate/release-candidate.tar"
    with archive.open("rb") as stream:
        expect(
            hashlib.file_digest(stream, "sha256").hexdigest(),
            archive_hash,
            "scanned archive SHA-256",
        )
    identity = inspect_archive(archive)
    image = f"127.0.0.1:{port}/publisher-test"
    env_file = directory / "publisher-test-env"
    output = directory / "publisher-test-output"
    env = {
        **os.environ,
        "RUNNER_TEMP": str(directory),
        "GITHUB_ENV": str(env_file),
        "GITHUB_OUTPUT": str(output),
        "IMAGE_NAME": image,
        "CANDIDATE_IMAGE": EXPECTED_CANDIDATE_IMAGE,
        "COMMIT_SHA": commit,
        "RELEASE_TAG": "v0.0.0-rc.1",
        "TESTED_CONFIG_DIGEST": identity["config_digest"],
        "CANDIDATE_LAYER_DIFF_IDS": json.dumps(
            identity["layer_diff_ids"], separators=(",", ":")
        ),
        "ARCHIVE_MANIFEST_DIGEST": identity["manifest_digest"] or "",
        "PROMOTION_DIGEST": "",
    }

    def step(name: str) -> None:
        subprocess.run(
            ["bash", "-c", workflow_step(name, job="publish")],
            cwd=directory,
            env=env,
            check=True,
        )

    def publish(version: str, source: str) -> str:
        output.write_text("")
        step("Promote immutable release aliases")
        receipt = dict(line.split("=", 1) for line in output.read_text().splitlines())
        expect(receipt["version_origin"], version, "version alias origin")
        expect(receipt["source_origin"], source, "source alias origin")
        return receipt["digest"]

    def read_manifest(reference: str) -> bytes:
        return subprocess.check_output(
            ["docker", "buildx", "imagetools", "inspect", reference, "--raw"]
        )

    def manifest_digest(reference: str) -> str:
        return "sha256:" + hashlib.sha256(read_manifest(reference)).hexdigest()

    env_file.write_text("")
    subprocess.run(
        [
            "docker",
            "info",
            "--format",
            "Before load: Docker {{.ServerVersion}} "
            "driver={{.Driver}} status={{json .DriverStatus}} images={{.Images}}",
        ],
        check=True,
    )
    step("Load and inspect validated candidate")
    loaded = dict(line.split("=", 1) for line in env_file.read_text().splitlines())
    env["LOADED_IMAGE_ID"] = loaded["LOADED_IMAGE_ID"]
    digest = publish("published", "published")
    verify_published_layers(
        read_manifest(f"{image}:{env['RELEASE_TAG']}"),
        digest,
        identity["layer_diff_ids"],
    )
    expect(manifest_digest(f"{image}:sha-{commit}"), digest, "new source alias")
    expect(publish("reused", "reused"), digest, "both existing aliases")

    # Recreate the RC5 version-only state in a separate, empty repository.
    partial = f"{image}-partial"
    subprocess.run(
        [
            "docker",
            "buildx",
            "imagetools",
            "create",
            "--prefer-index=false",
            "--tag",
            f"{partial}:{env['RELEASE_TAG']}",
            f"{image}@{digest}",
        ],
        check=True,
    )
    env["IMAGE_NAME"] = partial
    expect(publish("reused", "published"), digest, "version-only recovery")
    expect(manifest_digest(f"{partial}:sha-{commit}"), digest, "recovered source alias")

    env.update(IMAGE_NAME=image, PROMOTION_DIGEST=digest, RELEASE_TAG="v0.0.0")
    expect(publish("published", "reused"), digest, "promoted RC digest")
    env["SELECTED_DIGEST"] = digest
    step("Promote eligible latest alias last")
    for tag in ("v0.0.0-rc.1", "v0.0.0", f"sha-{commit}", "latest"):
        expect(manifest_digest(f"{image}:{tag}"), digest, tag)
    print(f"Verified local RC, recovery, stable and latest at {digest}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int)
    parser.add_argument("directory", type=Path)
    parser.add_argument("archive_sha256")
    parser.add_argument("commit")
    args = parser.parse_args()
    exercise(args.port, args.directory.resolve(), args.archive_sha256, args.commit)
