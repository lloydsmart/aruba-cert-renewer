#!/usr/bin/env bash

set -euo pipefail

image=${1:-aruba-cert-renewer:test}
unraid_icon_ref=${ARUBA_CERT_RENEWER_ICON_REF:-main}
repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/aruba-cert-renewer-smoke.XXXXXX")

cleanup() {
    rm -rf -- "$temporary_directory"
}
trap cleanup EXIT

if [[ ${ARUBA_CERT_RENEWER_TEST_EXISTING:-false} == true ]]; then
    docker image inspect "$image" >/dev/null
elif [[ ${ARUBA_CERT_RENEWER_TEST_EXISTING:-false} == false ]]; then
    docker build \
        --build-arg "UNRAID_ICON_REF=$unraid_icon_ref" \
        --tag "$image" \
        "$repository_root"
else
    printf '%s\n' 'Invalid existing-image test mode.' >&2
    exit 1
fi

docker run --pull never --rm \
    --network none \
    "$image" \
    --help >/dev/null

docker run --pull never --rm \
    --network none \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    "$image" \
    --help >/dev/null

docker run --pull never --rm \
    --network none \
    --read-only \
    --entrypoint python \
    "$image" \
    -c 'import importlib.metadata as metadata, importlib.util as util; ' \
    'assert util.find_spec("pip") is None; ' \
    'assert not any((dist.metadata.get("Name") or "").lower() == "pip" for dist in metadata.distributions())'

image_user=$(docker image inspect --format '{{.Config.User}}' "$image")
exposed_ports=$(docker image inspect --format '{{json .Config.ExposedPorts}}' "$image")
entrypoint=$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image")
default_command=$(docker image inspect --format '{{json .Config.Cmd}}' "$image")
unraid_icon=$(docker image inspect --format '{{index .Config.Labels "net.unraid.docker.icon"}}' "$image")
expected_unraid_icon="https://raw.githubusercontent.com/lloydsmart/aruba-cert-renewer/${unraid_icon_ref}/assets/icon.png"

[[ "$image_user" == "10001:10001" ]]
[[ "$exposed_ports" == "null" || "$exposed_ports" == "{}" ]]
[[ "$entrypoint" == '["python","/app/src/aruba_cert_renewer.py"]' ]]
[[ "$default_command" == '["--config","/config/config.toml","--renew-due"]' ]]
[[ "$unraid_icon" == "$expected_unraid_icon" ]]

docker run --pull never --rm \
    --network none \
    --read-only \
    --entrypoint /bin/sh \
    "$image" \
    -c 'test -z "$(find /config /run/secrets /run/aruba-cert-renewer-lifecycle -mindepth 1 -print -quit)" && test ! -w /app/src/aruba_cert_renewer.py && test ! -w /run/aruba-cert-renewer-lifecycle'

docker run --pull never --rm \
    --network none \
    --user 0:0 \
    --mount "type=bind,src=$temporary_directory,dst=/staging" \
    --entrypoint /bin/sh \
    "$image" \
    -c 'printf "%s\n" synthetic-api-key >/staging/opnsense_api_key
        printf "%s\n" synthetic-api-secret >/staging/opnsense_api_secret
        chown 0:10001 /staging/opnsense_api_key /staging/opnsense_api_secret
        chmod 0440 /staging/opnsense_api_key /staging/opnsense_api_secret'

[[ "$(stat -c '%u:%g %a' "$temporary_directory/opnsense_api_key")" == "0:10001 440" ]]
[[ "$(stat -c '%u:%g %a' "$temporary_directory/opnsense_api_secret")" == "0:10001 440" ]]

docker run --pull never --rm \
    --network none \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --mount "type=bind,src=$temporary_directory/opnsense_api_key,dst=/run/secrets/opnsense_api_key,readonly" \
    --mount "type=bind,src=$temporary_directory/opnsense_api_secret,dst=/run/secrets/opnsense_api_secret,readonly" \
    --env OPNSENSE_API_KEY_FILE=/run/secrets/opnsense_api_key \
    --env OPNSENSE_API_SECRET_FILE=/run/secrets/opnsense_api_secret \
    --entrypoint python \
    "$image" \
    -c 'import sys; sys.path.insert(0, "/app/src"); from opnsense_client import OPNsenseClient; OPNsenseClient("https://opnsense.example.com")'

if env -u ARUBA_CERT_RENEWER_IMAGE \
    docker compose --env-file /dev/null \
        -f "$repository_root/compose.example.yaml" config --quiet >/dev/null 2>&1; then
    printf '%s\n' "Compose example accepted a missing ARUBA_CERT_RENEWER_IMAGE" >&2
    exit 1
fi

ARUBA_CERT_RENEWER_IMAGE="$image" \
    docker compose --env-file /dev/null \
        -f "$repository_root/compose.example.yaml" config --quiet

ARUBA_CERT_RENEWER_IMAGE="$image" \
    docker compose --env-file /dev/null \
        -f "$repository_root/compose.example.yaml" config --format json |
    docker run --pull never --rm -i \
        --network none \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --entrypoint python \
        "$image" -c '
import json
import sys

volumes = json.load(sys.stdin)["services"]["aruba-cert-renewer"]["volumes"]
timezone_mounts = [mount for mount in volumes if mount["target"] == "/etc/localtime"]
assert len(timezone_mounts) == 1, "Expected one host timezone mount"
mount = timezone_mounts[0]
assert mount["type"] == "bind", "Host timezone must be a bind mount"
assert mount["source"] == "/etc/localtime", "Host timezone must come from /etc/localtime"
assert mount.get("read_only") is True, "Host timezone mount must be read-only"
lifecycle_mounts = [mount for mount in volumes if mount["target"] == "/run/aruba-cert-renewer-lifecycle"]
assert len(lifecycle_mounts) == 1, "Expected one lifecycle mount"
mount = lifecycle_mounts[0]
assert mount["type"] == "bind", "Lifecycle mount must be a bind mount"
assert mount["source"] == "/run/aruba-cert-renewer-lifecycle", "Lifecycle mount must use the host directory"
assert mount.get("read_only", False) is False, "Lifecycle mount must be writable"
'

printf '%s\n' "Container smoke tests passed for $image"
