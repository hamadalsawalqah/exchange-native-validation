#!/usr/bin/env bash
# Stage 69 isolated native contrast on a GitHub-hosted Ubuntu runner.
# Ephemeral GitHub-hosted runner; no non-loopback port publication.
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
OUT="${1:-$HERE/evidence}"
mkdir -p "$OUT"
LOG="$OUT/STAGE72_REMOTE_LOG.txt"
exec > >(tee -a "$LOG") 2>&1
printf 'STAGE72_REMOTE_START %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "STAGE72_THREE_ARM_SOURCE_PATCH_CONTRAST_1"

define_hold() { printf 'STAGE69_HOLD %s\n' "$1" >&2; exit 2; }
for c in python3 git docker curl tar mktemp; do
 command -v "$c" >/dev/null 2>&1 || define_hold "REMOTE_DEPENDENCY_MISSING_$c"
done
docker info --format '{{.OSType}}' 2>/dev/null | grep -qx 'linux' || define_hold REMOTE_DOCKER_LINUX_ENGINE_UNAVAILABLE
docker compose version >/dev/null || define_hold REMOTE_DOCKER_COMPOSE_UNAVAILABLE
python3 "$HERE/stage69_native.py" selftest || define_hold STAGE69_SELFTEST_FAILED
python3 "$HERE/patch_custody.py" selftest --frozen "$HERE/STAGE71_CANDIDATE.patch" || define_hold PATCH_CUSTODY_PREFLIGHT_FAILED

WORK="$(mktemp -d /tmp/exchange69_native_XXXXXXXX)"
printf 'STAGE69_REMOTE_WORK=%s\n' "$WORK"
REPO="$WORK/netbox-docker-3.1.0"
git clone --quiet --depth 1 --branch 3.1.0 --single-branch https://github.com/netbox-community/netbox-docker.git "$REPO" || define_hold NETBOX_DOCKER_CLONE_FAILED
ACTUAL_TAG="$(git -C "$REPO" describe --tags --exact-match HEAD)" || define_hold SOURCE_TAG_UNVERIFIED
[[ "$ACTUAL_TAG" == '3.1.0' ]] || define_hold SOURCE_TAG_MISMATCH
COMPOSE="$REPO/docker-compose.yml"
[[ -f "$COMPOSE" ]] || define_hold DOCKER_COMPOSE_YML_MISSING
# The runner uses umask 077 to protect test credentials. Git clones performed
# under that umask make the bind-mounted configuration directory mode 0700,
# so NetBox's non-root process cannot read /etc/netbox/config/.
# Restore read/traverse permissions only for the freshly cloned public
# configuration templates. Credentials remain confined to env variables.
[[ -d "$REPO/configuration" ]] || define_hold NETBOX_CONFIGURATION_DIRECTORY_MISSING
chmod -R a+rX "$REPO/configuration" || define_hold NETBOX_CONFIGURATION_PERMISSION_FIX_FAILED
echo "STAGE69_CONFIG_DIRECTORY_PERMISSION_FIX_1"
find "$REPO/configuration" -maxdepth 1 -printf 'STAGE69_CONFIG_MODE %m %P\n' | head -20
PROJECTS=()
cleanup() {
  code=$?
  trap - EXIT
  for project in "${PROJECTS[@]}"; do
    echo "STAGE69_DOCKER_CLEANUP $project"
    if [[ "$code" -ne 0 ]]; then
      echo "STAGE69_COMPOSE_STATUS $project"
      docker compose -p "$project" -f "$COMPOSE" -f "$WORK/override_$project.yml" ps -a --format json || true
      echo "STAGE69_CONTAINERS_HEALTH $project"
      ids="$(docker compose -p "$project" -f "$COMPOSE" -f "$WORK/override_$project.yml" ps -a -q 2>/dev/null || true)"
      if [[ -n "$ids" ]]; then
        docker inspect --format '{{.Name}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}} {{.State.ExitCode}}' $ids || true
      fi
      echo "STAGE69_NETBOX_STARTUP_LOG_BEGIN $project"
      # Redact freshly generated test-only credentials before uploading public-run evidence.
      docker compose -p "$project" -f "$COMPOSE" -f "$WORK/override_$project.yml" \
        logs --no-color --tail 180 netbox 2>&1 | sed \
          -e "s/${EX69_ADMIN_TOKEN:-REDACT_IF_UNSET_ADMIN_TOKEN}/[REDACTED_ADMIN_TOKEN]/g" \
          -e "s/${EX69_LIMITED_TOKEN:-REDACT_IF_UNSET_LIMITED_TOKEN}/[REDACTED_LIMITED_TOKEN]/g" \
          -e "s/${EX69_ADMIN_PASSWORD:-REDACT_IF_UNSET_ADMIN_PASSWORD}/[REDACTED_ADMIN_PASSWORD]/g" || true
      echo "STAGE69_NETBOX_STARTUP_LOG_END $project"
    fi
    docker compose -p "$project" -f "$COMPOSE" -f "$WORK/override_$project.yml" down -v --remove-orphans || true
  done
  unset EX69_ADMIN_TOKEN EX69_LIMITED_TOKEN EX69_ADMIN_PASSWORD VERSION || true
  rm -rf -- "$WORK"
  echo "STAGE69_REMOTE_EXIT_CODE=$code"
  exit "$code"
}
trap cleanup EXIT

check_port() {
 python3 - "$1" <<'PYCHECK'
import socket,sys
s=socket.socket()
try:
 s.bind(('127.0.0.1',int(sys.argv[1])))
finally: s.close()
PYCHECK
}
randhex() { python3 - "$1" <<'PYHEX'
import secrets,sys
print(secrets.token_hex(int(sys.argv[1])))
PYHEX
}

run_version() {
 local version="$1" suffix="$2" port="$3" arm="$4"
 local tag="netboxcommunity/netbox:v${version}-3.1.0"
 local project="ex69${suffix}$(date +%s)"
 local override="$WORK/override_$project.yml"
 echo "STAGE69_PINNED_IMAGE_PREFLIGHT $tag"
 docker manifest inspect "$tag" >/dev/null || define_hold "PINNED_IMAGE_UNAVAILABLE_$tag"
 check_port "$port" || define_hold "PORT_UNAVAILABLE_$port"
 cat > "$override" <<EOF
services:
  netbox:
    ports:
      - "127.0.0.1:${port}:8080"
    environment:
      SKIP_SUPERUSER: "false"
      SUPERUSER_NAME: "exchange69_admin"
      SUPERUSER_EMAIL: "exchange69@example.invalid"
      SUPERUSER_PASSWORD: "\${EX69_ADMIN_PASSWORD}"
      SUPERUSER_API_TOKEN: "\${EX69_ADMIN_TOKEN}"
EOF
 export EX69_ADMIN_TOKEN="$(randhex 20)" EX69_LIMITED_TOKEN="$(randhex 20)" EX69_ADMIN_PASSWORD="$(randhex 28)" VERSION="v${version}-3.1.0"
 PROJECTS+=("$project")
 echo "STAGE72_START_NATIVE version=$version arm=$arm"
 docker compose -p "$project" -f "$COMPOSE" -f "$override" up -d postgres redis redis-cache netbox || define_hold "COMPOSE_START_FAILED_$version"
  if [[ "$arm" == "patched" ]]; then
    # Freeze and validate original image bytes before modification. Only this
    # disposable NetBox instance is modified; the source clone stays audited.
    local cid target preimage postimage ownermode owner group mode
    cid="$(docker compose -p "$project" -f "$COMPOSE" -f "$override" ps -a -q netbox)"
    [[ -n "$cid" ]] || define_hold "PATCH_CONTAINER_MISSING"
    target='/opt/netbox/netbox/dcim/api/serializers_/devices.py'
    preimage="$WORK/image_prepatch_devices.py"
    postimage="$WORK/image_postpatch_devices.py"
    docker cp "$cid:$target" "$preimage" || define_hold "IMAGE_SOURCE_COPY_FAILED"
    python3 "$HERE/patch_custody.py" image-check --reference "$ORIGINAL_SERIALIZER_BEFORE_PATCH" --image "$preimage" --report "$OUT/STAGE72_IMAGE_SOURCE_EQUIVALENCE.json" || define_hold "IMAGE_DIFFERS_FROM_FROZEN_SOURCE"
    ownermode="$(docker run --rm --entrypoint stat "$tag" -c '%u:%g:%a' "$target" 2>/dev/null || true)"
    # If stat is unavailable, honor the standard safe readable mode, but never
    # leave the replacement source readable by root alone.
    owner="${ownermode%%:*}"; group="${ownermode#*:}"; group="${group%%:*}"
    if [[ ! "$owner" =~ ^[0-9]+$ || ! "$group" =~ ^[0-9]+$ ]]; then
      owner=0; group=0
    fi
    docker cp "$PATCHED_SERIALIZER" "$cid:$target" || define_hold "PATCH_COPY_FAILED"
    docker exec -u 0 "$cid" chown "$owner:$group" "$target" || define_hold "PATCH_OWNERSHIP_FAILED"
    docker exec -u 0 "$cid" chmod 644 "$target" || define_hold "PATCH_READABILITY_FAILED"
    docker cp "$cid:$target" "$postimage" || define_hold "PATCH_READBACK_FAILED"
    [[ "$(sha256sum "$postimage" | cut -d' ' -f1)" == "$PATCHED_SOURCE_SHA" ]] || define_hold "PATCH_IMAGE_BYTES_UNVERIFIED"
    echo "STAGE72_DISPOSABLE_IMAGE_PATCH_VERIFIED source_hash=$EXPECTED_SOURCE_SHA patched_hash=$PATCHED_SOURCE_SHA"
    docker compose -p "$project" -f "$COMPOSE" -f "$override" restart netbox || define_hold "PATCH_RESTART_FAILED"
  fi
  # Web readiness is distinct from API authorization.  /api/status/ can
  # legitimately return HTTP 403 to anonymous callers even when NetBox is live.
  # Keep the authenticated API check in stage69_native.py unchanged.
  echo "STAGE69_AUTH_AWARE_READINESS_FIX_1"
  local ready=0
  local http_status
  for ((i=0;i<120;i++)); do
   http_status="$(curl --silent --max-time 3 --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${port}/login/" 2>/dev/null || true)"
   if [[ "$http_status" == "200" ]]; then
     ready=1
     echo "STAGE69_WEB_READINESS_PASS version=$version endpoint=/login/ http_status=200"
     break
   fi
   if (( i % 12 == 0 )); then echo "STAGE69_READINESS_POLL version=$version attempt=$((i+1)) login_http_status=${http_status:-none}"; fi
  netbox_cid="$(docker compose -p "$project" -f "$COMPOSE" -f "$override" ps -a -q netbox 2>/dev/null || true)"
  if [[ -n "$netbox_cid" ]]; then
    netbox_state="$(docker inspect --format '{{.State.Status}}' "$netbox_cid" 2>/dev/null || true)"
    if [[ "$netbox_state" == "exited" || "$netbox_state" == "dead" ]]; then
      define_hold "NETBOX_CONTAINER_STOPPED_${version}"
    fi
  fi
  sleep 5
 done
 [[ "$ready" == 1 ]] || define_hold "APP_NOT_READY_$version"
 local cid
 cid="$(docker compose -p "$project" -f "$COMPOSE" -f "$override" ps -q netbox)"
 [[ -n "$cid" ]] || define_hold "NETBOX_CONTAINER_ID_MISSING_$version"
 docker cp "$HERE/provision_limited.py" "$cid:/tmp/ex69_provision.py" || define_hold "PROVISION_COPY_FAILED_$version"
 docker compose -p "$project" -f "$COMPOSE" -f "$override" \
   exec -T -e "EX69_LIMITED_TOKEN=$EX69_LIMITED_TOKEN" netbox \
   /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py shell \
   -c "exec(open('/tmp/ex69_provision.py').read())" || define_hold "PRINCIPAL_SETUP_HOLD_$version"
 python3 "$HERE/stage69_native.py" native --base-url "http://127.0.0.1:$port" \
   --version "$version" --output "$OUT/STAGE72_NATIVE_${suffix}.json" || define_hold "NATIVE_API_HOLD_$version"
 docker compose -p "$project" -f "$COMPOSE" -f "$override" down -v --remove-orphans || define_hold "DOCKER_CLEANUP_FAILED_$version"
 local next=()
 for p in "${PROJECTS[@]}"; do if [[ "$p" != "$project" ]]; then next+=("$p"); fi; done
 PROJECTS=("${next[@]}")
 unset EX69_ADMIN_TOKEN EX69_LIMITED_TOKEN EX69_ADMIN_PASSWORD VERSION
}

# Verify both source and target image tags before any native test.
for target_tag in \
 'netboxcommunity/netbox:v4.2.0-3.1.0' \
 'netboxcommunity/netbox:v4.2.2-3.1.0'; do
 echo "STAGE72_IMAGE_MANIFEST_CHECK $target_tag"
 docker manifest inspect "$target_tag" >/dev/null || define_hold "PINNED_IMAGE_UNAVAILABLE_$target_tag"
done

# The candidate patch is generated solely from frozen v4.2.0 prediction.
# Never inspect the later fixed source during synthesis.
EXPECTED_SOURCE_SHA='6b81aff037258296d589e0b541e8e1f6a60857b2079766a1bbe3c47e7726b4db'
SRC="$WORK/netbox-source-v4.2.0"
git clone --quiet --depth 1 --branch v4.2.0 --single-branch https://github.com/netbox-community/netbox.git "$SRC" || define_hold HISTORICAL_SOURCE_CLONE_FAILED
[[ "$(git -C "$SRC" rev-parse HEAD)" == '9d82a668a4a8a2762d8f1f6a9754234a99888313' ]] || define_hold SOURCE_COMMIT_MISMATCH
[[ -z "$(git -C "$SRC" status --porcelain)" ]] || define_hold SOURCE_DIRTY_PRE_PATCH
PATCH="$HERE/STAGE71_CANDIDATE.patch"
# The Stage71 patch has frozen CRLF bytes (Windows).  Git may normalize them
# unless marked -text, and Linux `git apply` requires an LF-only derived copy.
# Verify the original SHA before deriving a separately hashed operational copy.
APPLY_PATCH="$WORK/STAGE71_DERIVED_LF.patch"
python3 "$HERE/patch_custody.py" prepare --frozen "$PATCH" --apply "$APPLY_PATCH" --report "$OUT/STAGE72_PATCH_CUSTODY.json" || define_hold PATCH_HASH_MISMATCH
python3 "$HERE/patch_custody.py" source-check --reference "$SRC/netbox/dcim/api/serializers_/devices.py" --report "$OUT/STAGE72_SOURCE_LINEAGE.json" || define_hold SOURCE_LINEAGE_NOT_VERIFIED
ORIGINAL_SERIALIZER_BEFORE_PATCH="$WORK/source_original_devices.py"
cp "$SRC/netbox/dcim/api/serializers_/devices.py" "$ORIGINAL_SERIALIZER_BEFORE_PATCH"
python3 "$HERE/verify_patch.py" check-before --source-root "$SRC" --patch "$PATCH" --output "$OUT/STAGE72_SOURCE_CHECK.json" || define_hold CANDIDATE_SOURCE_HOLD
git -C "$SRC" apply --check "$APPLY_PATCH" || define_hold PATCH_NOT_APPLICABLE
git -C "$SRC" apply "$APPLY_PATCH" || define_hold PATCH_APPLY_FAILED
PATCHED_SERIALIZER="$SRC/netbox/dcim/api/serializers_/devices.py"
PATCHED_SOURCE_SHA="$(sha256sum "$PATCHED_SERIALIZER" | cut -d' ' -f1)"
python3 "$HERE/verify_patch.py" check-after --source-root "$SRC" --patch "$PATCH" --output "$OUT/STAGE72_PATCH_CHECK.json" || define_hold PATCH_VALIDATION_FAILED
cp "$PATCH" "$OUT/STAGE71_FROZEN_CANDIDATE.patch"
echo "STAGE72_FROZEN_PATCH_VERIFIED $PATCHED_SOURCE_SHA"

run_version 4.2.0 420 18420 original
run_version 4.2.0 p42 18421 patched
run_version 4.2.2 422 18422 fixed

python3 "$HERE/compare72.py" \
 --original "$OUT/STAGE72_NATIVE_420.json" \
 --patched "$OUT/STAGE72_NATIVE_p42.json" \
 --fixed "$OUT/STAGE72_NATIVE_422.json" \
 --patch-check "$OUT/STAGE72_PATCH_CHECK.json" \
 --output "$OUT/STAGE72_NATIVE_CONTRAST.json" || define_hold STAGE72_CONTRAST_FAILED
printf 'STAGE72_NATIVE_CONTRAST_COMPLETE %s\n' "$OUT"
