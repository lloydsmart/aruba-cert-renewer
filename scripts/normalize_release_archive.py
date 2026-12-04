#!/usr/bin/env python3
"""Convert a validated single-image Docker export to the classic handoff format.

Docker 29 can save OCI metadata with uncompressed layer blobs. The caller must
export one explicit platform, since an unrestricted save can contain a nested
index with build attestations. The archive's manifest is an export representation,
not the registry's compressed image manifest. Keep those identities separate:
validate every source byte, preserve the exact tested config and ordered
uncompressed layer identities, and emit the classic Docker archive already
understood independently by the publisher and Syft.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from release_candidate import (
    ARCHIVE_METADATA_MAX_BYTES,
    DIGEST_RE,
    EXPECTED_CANDIDATE_IMAGE,
    OCI_MANIFEST_MEDIA_TYPES,
    CandidateError,
    _json_value,
    inspect_archive,
)


def normalize(
    source: Path,
    destination: Path,
    expected_diff_ids: list[str],
    *,
    expected_config_digest: str | None = None,
    untagged_export: bool = False,
) -> None:
    identity = inspect_archive(
        source, allow_raw_oci=True, untagged_export=untagged_export
    )
    if identity["layer_diff_ids"] != expected_diff_ids:
        raise CandidateError("exported image ordered layer diff IDs do not match")
    if expected_config_digest is not None and (
        identity["config_digest"] != expected_config_digest
    ):
        raise CandidateError("exported image config digest does not match")
    # Exclusive output prevents overwriting another candidate or the input.
    with tarfile.open(source, "r:*") as original, destination.open("xb") as output:
        manifest = json.load(original.extractfile("manifest.json"))[0]
        media_types = ["application/vnd.docker.image.rootfs.diff.tar"] * len(
            manifest["Layers"]
        )
        if identity["format"] == "oci-single-manifest":
            image_manifest = json.load(
                original.extractfile(
                    "blobs/sha256/"
                    + identity["manifest_digest"].removeprefix("sha256:")
                )
            )
            media_types = [layer["mediaType"] for layer in image_manifest["layers"]]
        config_name = identity["config_digest"].removeprefix("sha256:") + ".json"
        layer_names = [
            f"{diff_id.removeprefix('sha256:')}/layer.tar"
            for diff_id in identity["layer_diff_ids"]
        ]
        # The validated input rejects repeated layer paths; reject repeated diff
        # IDs too because the classic format must not contain duplicate members.
        if len(set(layer_names)) != len(layer_names):
            raise CandidateError("repeated layer diff IDs cannot be normalized")
        with tarfile.open(
            fileobj=output, mode="w", format=tarfile.USTAR_FORMAT
        ) as target:
            config = original.extractfile(manifest["Config"]).read()
            info = tarfile.TarInfo(config_name)
            info.size = len(config)
            target.addfile(info, io.BytesIO(config))
            for old_name, new_name, media_type in zip(
                manifest["Layers"], layer_names, media_types, strict=True
            ):
                stream = original.extractfile(old_name)
                if media_type.endswith("gzip"):
                    # Source gzip expansion was bounded and authenticated above.
                    # Spool to disk, rather than retaining a large layer in RAM.
                    with tempfile.TemporaryFile() as expanded:
                        with gzip.GzipFile(fileobj=stream) as decoded:
                            while chunk := decoded.read(1024 * 1024):
                                expanded.write(chunk)
                        info = tarfile.TarInfo(new_name)
                        info.size = expanded.tell()
                        expanded.seek(0)
                        target.addfile(info, expanded)
                else:
                    info = tarfile.TarInfo(new_name)
                    info.size = original.getmember(old_name).size
                    target.addfile(info, stream)
            raw = json.dumps(
                [
                    {
                        "Config": config_name,
                        "RepoTags": [EXPECTED_CANDIDATE_IMAGE],
                        "Layers": layer_names,
                    }
                ],
                separators=(",", ":"),
            ).encode()
            info = tarfile.TarInfo("manifest.json")
            info.size = len(raw)
            target.addfile(info, io.BytesIO(raw))
    normalized = inspect_archive(destination)
    for field in ("config_digest", "layer_diff_ids"):
        if normalized[field] != identity[field]:
            raise CandidateError(f"normalization changed {field}")


def export(
    image: str,
    destination: Path,
    *,
    build_descriptor: dict[str, object] | None = None,
    build_config_digest: str | None = None,
) -> tuple[str, str]:
    signed_digest = None
    local_id = None
    if build_descriptor is None:
        signed_digest = image.rpartition("@")[2] if "@" in image else None
        if image.startswith("-") or DIGEST_RE.fullmatch(signed_digest or image) is None:
            raise CandidateError(
                "release export requires a full image ID or registry digest reference"
            )
        local_id = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{.Id}}", image], text=True
        ).strip()
        if DIGEST_RE.fullmatch(local_id) is None:
            raise CandidateError("Docker did not return a full local image ID")
        if DIGEST_RE.fullmatch(image) and image != local_id:
            raise CandidateError(
                "the requested image ID does not match the local Docker target"
            )
    platform_args = ["--platform", "linux/amd64"]
    selected_raw = subprocess.check_output(
        [
            "docker",
            "image",
            "inspect",
            *platform_args,
            "--format",
            "{{json .}}",
            local_id or image,
        ]
    )
    if len(selected_raw) > ARCHIVE_METADATA_MAX_BYTES:
        raise CandidateError("Docker image inspection exceeds its size bound")
    selected = _json_value(selected_raw, "Docker image inspection", dict)
    if (
        selected.get("Os"),
        selected.get("Architecture"),
        selected.get("Variant", ""),
    ) != (
        "linux",
        "amd64",
        "",
    ):
        raise CandidateError("local release image must select linux/amd64")
    rootfs = selected.get("RootFS")
    if type(rootfs) is not dict or rootfs.get("Type") != "layers":
        raise CandidateError("local release image has an invalid rootfs")
    if local_id is None:
        # The Docker build exporter produces one image manifest. Its loaded
        # platform ID is addressable on either store, with backend-specific meaning.
        local_id = selected.get("Id")
        if type(local_id) is not str or DIGEST_RE.fullmatch(local_id) is None:
            raise CandidateError("Docker did not return a full local image ID")
    # The classic store identifies images by config. Containerd identifies them
    # by target descriptor. The validated save by immutable ID supplies the
    # config bytes even if Docker changes the export's manifest representation.
    descriptor = selected.get("Descriptor")
    config_digest = build_config_digest
    if descriptor is None:
        if selected.get("Id") != local_id:
            raise CandidateError(
                "classic Docker image inspection returned a different ID"
            )
        if config_digest is not None and config_digest != local_id:
            raise CandidateError(
                "BuildKit config digest does not match the classic image ID"
            )
        config_digest = local_id
    elif (
        type(descriptor) is not dict
        or descriptor.get("mediaType") not in OCI_MANIFEST_MEDIA_TYPES
        or type(descriptor.get("digest")) is not str
        or DIGEST_RE.fullmatch(descriptor["digest"]) is None
        or descriptor["digest"] != selected.get("Id")
        or (signed_digest is not None and descriptor["digest"] != signed_digest)
    ):
        raise CandidateError(
            "Docker platform inspection did not return one image manifest"
        )
    elif build_descriptor is not None and any(
        descriptor.get(key) != value for key, value in build_descriptor.items()
    ):
        raise CandidateError("local image descriptor does not match BuildKit metadata")
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        source = Path(directory) / "docker-save.tar"
        subprocess.run(
            [
                "docker",
                "image",
                "save",
                *platform_args,
                "--output",
                str(source),
                local_id,
            ],
            check=True,
        )
        normalize(
            source,
            destination,
            rootfs.get("Layers"),
            expected_config_digest=config_digest,
            untagged_export=True,
        )
    with destination.open("rb") as archive:
        digest = hashlib.file_digest(archive, "sha256").hexdigest()
    return local_id, digest


def build_identity(path: Path) -> tuple[dict[str, object], str]:
    with path.open("rb") as metadata:
        raw = metadata.read(ARCHIVE_METADATA_MAX_BYTES + 1)
    if len(raw) > ARCHIVE_METADATA_MAX_BYTES:
        raise CandidateError("BuildKit metadata exceeds its size bound")
    value = _json_value(raw, "BuildKit metadata", dict)
    target = value.get("containerimage.digest")
    config = value.get("containerimage.config.digest")
    if type(target) is not str or DIGEST_RE.fullmatch(target) is None:
        raise CandidateError("BuildKit did not report a valid image target digest")
    if type(config) is not str or DIGEST_RE.fullmatch(config) is None:
        raise CandidateError("BuildKit did not report a valid config digest")
    if target == config:
        raise CandidateError(
            "BuildKit target manifest and config digests must be distinct"
        )
    descriptor = value.get("containerimage.descriptor")
    if (
        type(descriptor) is not dict
        or descriptor.get("digest") != target
        or type(descriptor.get("mediaType")) is not str
        or descriptor.get("mediaType") not in OCI_MANIFEST_MEDIA_TYPES
        or type(descriptor.get("size")) is not int
        or not 0 < descriptor["size"] <= ARCHIVE_METADATA_MAX_BYTES
    ):
        raise CandidateError(
            "BuildKit reported an invalid or inconsistent image descriptor"
        )
    annotations = descriptor.get("annotations", {})
    if (
        type(annotations) is not dict
        or annotations.get("config.digest", config) != config
    ):
        raise CandidateError(
            "BuildKit descriptor disagrees with its recorded config digest"
        )
    platform = descriptor.get("platform", {"os": "linux", "architecture": "amd64"})
    if type(platform) is not dict or (
        platform.get("os"),
        platform.get("architecture"),
        platform.get("variant", ""),
    ) != ("linux", "amd64", ""):
        raise CandidateError("BuildKit descriptor must select linux/amd64")
    return {key: descriptor[key] for key in ("digest", "mediaType", "size")}, config


def export_build(metadata: Path, archive: Path, destination: Path) -> tuple[str, str]:
    descriptor, config_digest = build_identity(metadata)
    built = inspect_archive(archive, expected_manifest=descriptor)
    if built["config_digest"] != config_digest:
        raise CandidateError(
            "BuildKit archive config does not match its recorded config digest"
        )
    subprocess.run(
        [
            "docker",
            "image",
            "load",
            "--platform",
            "linux/amd64",
            "--input",
            str(archive),
        ],
        check=True,
        stdout=sys.stderr,
    )
    return export(
        EXPECTED_CANDIDATE_IMAGE,
        destination,
        build_descriptor=descriptor,
        build_config_digest=config_digest,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    origin = parser.add_mutually_exclusive_group(required=True)
    origin.add_argument(
        "--image", help="local image ID or pulled registry digest reference"
    )
    origin.add_argument(
        "--build-metadata", nargs=2, type=Path, metavar=("METADATA", "BUILD_ARCHIVE")
    )
    arguments = parser.parse_args()
    try:
        local_id, archive_digest = (
            export_build(*arguments.build_metadata, arguments.destination)
            if arguments.build_metadata is not None
            else export(arguments.image, arguments.destination)
        )
    except (CandidateError, subprocess.CalledProcessError, OSError) as error:
        raise SystemExit(f"Release archive export failed: {error}") from error
    print(f"QUALIFICATION_IMAGE_ID={local_id}")
    print(f"QUALIFICATION_ARCHIVE_SHA256={archive_digest}")
