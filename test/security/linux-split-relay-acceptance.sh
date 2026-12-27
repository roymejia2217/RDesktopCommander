#!/usr/bin/env bash
# Disposable hosted Linux acceptance of the installed relay and real UID boundary.
# Never execute this fixture on an owner's workstation or with real credentials.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
   ${RUNNER_OS:-} == Linux && $(id -u) != 0 ]] || exit 1
provider=rdc-tunnel-provider
desktop=rdc-relay-desktop-fixture
unit=rdc-mcp-relay.socket
template=rdc-mcp-relay@.service
units=/run/systemd/system
dropin="$units/$template.d"
socket_dir=/run/rdc-mcp-relay
private=/run/rdc-relay-fixture-private
code=/run/rdc-relay-fixture-code
node=/opt/r-desktop-commander/runtime/node
relay=/opt/r-desktop-commander/dist/platform/linux/tunnel-mcp-relay.js
source=packaging/experimental/linux/systemd
for name in "$provider" "$desktop"; do
  if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then
    echo 'Unexpected existing fixture principal' >&2; exit 1
  fi
done
for target in "$units/$unit" "$units/$template" "$dropin" "$socket_dir" "$private" "$code"; do
  [[ ! -e "$target" && ! -L "$target" ]] || exit 1
done
test -x "$node"
test -f "$relay"
provider_created=0
desktop_created=0
units_created=0
cleanup() {
  status=$?
  trap - EXIT
  set +e
  if (( units_created )); then
    sudo systemctl stop "$unit" || status=1
    sudo systemctl stop 'rdc-mcp-relay@*.service' || status=1
    sudo rm -f "$units/$unit" "$units/$template" "$dropin/10-fixture.conf" || status=1
    if [[ -d "$dropin" ]]; then sudo rmdir "$dropin" || status=1; fi
    sudo systemctl daemon-reload || status=1
  fi
  if [[ -d "$socket_dir" ]]; then sudo rmdir "$socket_dir" || status=1; fi
  if [[ -d "$private" ]]; then
    sudo rm -f "$private/provider.key" || status=1
    sudo rmdir "$private" || status=1
  fi
  if [[ -d "$code" ]]; then
    sudo rm -f "$code/echo.mjs" || status=1
    sudo rmdir "$code" || status=1
  fi
  if (( desktop_created )); then sudo userdel "$desktop" || status=1; fi
  if (( provider_created )); then sudo userdel "$provider" || status=1; fi
  exit "$status"
}
trap cleanup EXIT
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$provider"
provider_created=1
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$desktop"
desktop_created=1
provider_uid=$(id -u "$provider")
desktop_uid=$(id -u "$desktop")
[[ "$provider_uid" != "$desktop_uid" && "$provider_uid" != 0 && "$desktop_uid" != 0 ]]
sudo install -d -m 0700 -o "$provider" -g "$provider" "$private"
sudo install -m 0600 -o "$provider" -g "$provider" /dev/null "$private/provider.key"
printf 'synthetic-fixture-only' | sudo tee "$private/provider.key" >/dev/null
sudo -u "$provider" test -r "$private/provider.key"
sudo -u "$desktop" test -r /dev/null
if sudo -u "$desktop" test -r "$private/provider.key"; then
  echo 'Desktop principal can read provider credential fixture' >&2; exit 1
fi
sudo install -d -m 0755 "$code"
sudo tee "$code/echo.mjs" >/dev/null <<'NODE'
import { access } from 'node:fs/promises';
try {
  await access('/run/rdc-relay-fixture-private/provider.key');
  process.exit(1);
} catch (error) {
  if (error.code !== 'EACCES') process.exit(1);
}
process.stdout.write('uid=' + process.getuid() + ';secret=denied\n');
process.stdin.pipe(process.stdout);
NODE
sudo chmod 0644 "$code/echo.mjs"
units_created=1
sudo install -m 0644 "$source/$unit" "$units/$unit"
sudo install -m 0644 "$source/$template" "$units/$template"
sudo install -d -m 0755 "$dropin"
# Fixture-only authorization: selects the synthetic desktop UID and replaces
# the actual MCP entrypoint with a bounded echo/custody witness.
sudo tee "$dropin/10-fixture.conf" >/dev/null <<DROPIN
[Service]
User=$desktop
Group=$desktop
WorkingDirectory=/
ExecCondition=
ExecStart=
ExecStart=$node $code/echo.mjs
DROPIN
sudo systemd-analyze verify "$units/$unit" "$units/$template"
sudo systemctl daemon-reload
sudo systemctl start "$unit"
sudo systemctl is-active --quiet "$unit"
[[ $(stat -c '%u:%g:%a' "$socket_dir/mcp.sock") == "0:$(id -g "$provider"):660" ]]
# The desktop caller must not be able to connect directly to the provider socket.
sudo -u "$desktop" "$node" --input-type=module -e '
import { createConnection } from "node:net";
const socket = createConnection("/run/rdc-mcp-relay/mcp.sock");
socket.once("connect", () => { socket.destroy(); process.exitCode = 1; });
socket.once("error", error => { process.exitCode = error.code === "EACCES" ? 0 : 1; });
'
response=$(printf 'relay-fixture-roundtrip' | sudo -u "$provider" timeout 15 "$node" "$relay")
[[ "$response" == "uid=$desktop_uid;secret=denied"$'\n'"relay-fixture-roundtrip" ]]
echo 'Installed split-principal relay: PASS (real systemd socket and distinct UIDs; synthetic key)'
