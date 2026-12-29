//go:build linux

package managedtunnel_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openai/tunnel-client/pkg/controlplane/wiretypes"
)

// Only the hosted disposable package runner may exercise this synthetic plane.
// Unlike the transport witness, this starts the exact shipping units and MCP.
func TestSplitOfficialTunnelDesktopRoundTrip(t *testing.T) {
	if os.Getenv("JDC_MANAGED_TUNNEL_ACCEPTANCE") != "1" ||
		os.Getenv("GITHUB_ACTIONS") != "true" ||
		os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("RUNNER_OS") != "Linux" ||
		os.Getenv("GITHUB_REPOSITORY") != "roymejia2217/RDesktopCommander" ||
		os.Geteuid() == 0 {
		t.Fatal("requires authorized disposable hosted Linux runner")
	}
	const service = "rdc-split-tunnel.service"
	const timer = "rdc-split-health.timer"
	const monitor = "rdc-split-health.service"
	const socket = "rdc-mcp-relay.socket"
	const account = "rdc-split-e2e-desktop"
	const provider = "rdc-tunnel-provider"
	const home = "/var/lib/rdc-split-e2e-desktop"
	const envelope = "/etc/rdc/tunnel"
	const policy = "/etc/systemd/system/rdc-mcp-relay@.service.d"
	const key = "rdc-synthetic-split-key-not-real"
	const tunnel = "tunnel_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const status = "/run/rdc-split-health/status.json"
	const witness = home + "/witness.txt"
	const witnessValue = "RDC_SPLIT_DESKTOP_READ_ACCEPTANCE"
	const secret = envelope + "/private/control-plane-api-key"
	for _, path := range []string{"/etc/rdc", policy, home, "/run/rdc-split-tunnel", "/run/rdc-split-health", "/var/lib/rdc-split-tunnel"} {
		root(t, "test", "!", "-e", path)
		root(t, "test", "!", "-L", path)
	}
	for _, db := range []string{"passwd", "group"} {
		if _, err := command(t, "getent", db, account); err == nil {
			t.Fatal("unexpected desktop fixture identity")
		}
	}
	root(t, "systemd-sysusers", "/usr/lib/sysusers.d/rdc-tunnel-provider.conf")
	root(t, "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", home, "--shell", "/bin/bash", account)
	t.Cleanup(func() { cleanupRoot(t, "userdel", account) })
	root(t, "install", "-d", "-m", "0700", "-o", account, "-g", account, home)
	t.Cleanup(func() { cleanupRoot(t, "rm", "-rf", "--", home) })
	dir := t.TempDir()
	root(t, "install", "-m", "0600", "-o", account, "-g", account, fixtureFile(t, dir, "witness", witnessValue), witness)
	uid := must(t, "id", "-u", account)
	gid := must(t, "id", "-g", account)
	if uid == "0" || uid == must(t, "id", "-u", provider) {
		t.Fatal("identity separation lost")
	}
	if _, err := command(t, "sudo", "-n", "-u", provider, "test", "-r", witness); err == nil {
		t.Fatal("provider may not read desktop witness directly")
	}

	batch := func(prefix string) []json.RawMessage {
		return []json.RawMessage{
			rpcCommand(prefix+"-init", fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"rdc-split-e2e","version":"1"}}}`, prefix+"-init")),
			rpcCommand(prefix+"-ack", `{"jsonrpc":"2.0","method":"notifications/initialized"}`),
			rpcCommand(prefix+"-list", fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"tools/list"}`, prefix+"-list")),
			rpcCommand(prefix+"-read", fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"tools/call","params":{"name":"read_file","arguments":{"path":%q}}}`, prefix+"-read", witness)),
			rpcCommand(prefix+"-deny", fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"tools/call","params":{"name":"read_file","arguments":{"path":%q}}}`, prefix+"-deny", secret)),
		}
	}
	plane := newManagedPlane(t, key, tunnel, batch("first"))
	if plane.BaseURL().Hostname() != "127.0.0.1" {
		t.Fatal("nonlocal fixture plane")
	}
	createDir(t, "/etc/rdc")
	createDir(t, envelope)
	createDir(t, envelope+"/profiles")
	createDir(t, envelope+"/private")
	root(t, "chmod", "0700", envelope+"/private")
	profile := fmt.Sprintf("config_version: 1\ncontrol_plane:\n  base_url: %q\n  tunnel_id: %q\n  api_key: file:/run/credentials/%s/control-plane-api-key\ncloudflared:\n  managed: false\nadmin_ui:\n  open_browser: false\n", plane.BaseURL().String(), tunnel, service)
	installFile(t, fixtureFile(t, dir, "profile", profile), envelope+"/profiles/rdc-managed.yaml", "0644")
	installFile(t, fixtureFile(t, dir, "key", key), secret, "0600")
	if _, err := command(t, "sudo", "-n", "-u", account, "test", "-r", secret); err == nil {
		t.Fatal("desktop can read protected key")
	}
	createDir(t, policy)
	installFile(t, fixtureFile(t, dir, "policy", fmt.Sprintf("[Service]\nUser=%s\nGroup=%s\nExecCondition=\nEnvironment=XDG_RUNTIME_DIR=/run/user/%s\nEnvironment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%s/bus\n", uid, gid, uid, uid)), policy+"/10-rdc-desktop.conf", "0644")
	root(t, "systemctl", "daemon-reload")
	t.Cleanup(func() {
		cleanupRoot(t, "systemctl", "stop", service, timer, monitor, socket)
		cleanupRoot(t, "systemctl", "stop", "rdc-mcp-relay@*.service")
		cleanupRoot(t, "systemctl", "clean", "--what=state,runtime", service)
		cleanupRoot(t, "systemctl", "clean", "--what=runtime", monitor)
		cleanupRoot(t, "systemctl", "daemon-reload")
	})
	root(t, "systemctl", "enable", "--now", service)
	t.Cleanup(func() { cleanupRoot(t, "systemctl", "disable", service) })
	verifyHealth := func() {
		t.Helper()
		deadline := time.Now().Add(40 * time.Second)
		for time.Now().Before(deadline) {
			raw, err := os.ReadFile(status)
			var v struct {
				Kind, Invocation, LocalHealth           string
				ControlPlanePoll, McpInitializeObserved *bool
				ControlPlanePollAtMs, ObservedAtMs      *int64
				ToolDiscovery, ControlPlaneProblem      string
			}
			if err == nil && json.Unmarshal(raw, &v) == nil &&
				v.Kind == "rdc_split_health_v3" && v.LocalHealth == "ready" &&
				v.ControlPlanePoll != nil && *v.ControlPlanePoll &&
				v.ControlPlanePollAtMs != nil && v.ObservedAtMs != nil &&
				*v.ControlPlanePollAtMs > 0 && *v.ControlPlanePollAtMs <= *v.ObservedAtMs &&
				*v.ObservedAtMs-*v.ControlPlanePollAtMs <= 300000 &&
				*v.ObservedAtMs <= time.Now().UnixMilli()+1000 &&
				time.Now().UnixMilli()-*v.ObservedAtMs <= 15000 &&
				v.McpInitializeObserved != nil && *v.McpInitializeObserved &&
				v.ToolDiscovery == "observed_complete" && v.ControlPlaneProblem == "none" {
				current := root(t, "systemctl", "show", "--property=InvocationID", "--value", service)
				if current == v.Invocation {
					return
				}
			}
			time.Sleep(time.Second)
		}
		t.Fatal("no current ready health, successful poll and observed MCP catalog from installed observer")
	}
	wait := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		if err := plane.WaitUntilIdle(ctx); err != nil {
			t.Fatalf("split MCP did not complete: %v", err)
		}
		verifyHealth()
	}
	wait()
	first := root(t, "systemctl", "show", "--property=InvocationID", "--value", service)
	root(t, "systemctl", "stop", service)
	if err := plane.enqueueAfterIdle(batch("second")); err != nil {
		t.Fatal(err)
	}
	root(t, "systemctl", "start", service)
	wait()
	if second := root(t, "systemctl", "show", "--property=InvocationID", "--value", service); second == first {
		t.Fatal("restart did not replace invocation")
	}
	// Reinstall the exact verified package through dpkg, not direct helper
	// calls, with the real enrolled provider and desktop MCP connection.
	deb := os.Getenv("JDC_ACCEPTANCE_DEB")
	runnerTemp := os.Getenv("RUNNER_TEMP")
	expected := filepath.Join(runnerTemp, "jdc-installer-output", "UNPUBLISHED-jdc-installer-linux-x64.deb")
	if !filepath.IsAbs(runnerTemp) || deb != expected {
		t.Fatal("exact hosted candidate path required for package lifecycle")
	}
	if info, err := os.Lstat(deb); err != nil || !info.Mode().IsRegular() {
		t.Fatal("candidate package missing or not regular")
	}
	beforeProfile := root(t, "sha256sum", envelope+"/profiles/rdc-managed.yaml")
	beforePolicy := root(t, "sha256sum", policy+"/10-rdc-desktop.conf")
	reinstall := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sudo", "-n", "/usr/bin/dpkg", "-i", deb)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("candidate reinstall failed: %v: %s", err, output)
		}
		if got := must(t, "dpkg-query", "-W", "-f=${Status}", "r-desktop-commander"); got != "install ok installed" {
			t.Fatal("package did not finish configuration")
		}
		root(t, "test", "!", "-e", "/run/rdc-package-transition")
		root(t, "cmp", "--silent", filepath.Join(dir, "key"), secret)
		if root(t, "sha256sum", envelope+"/profiles/rdc-managed.yaml") != beforeProfile ||
			root(t, "sha256sum", policy+"/10-rdc-desktop.conf") != beforePolicy {
			t.Fatal("package reinstall changed enrolled profile or desktop identity")
		}
		if _, err := command(t, "sudo", "-n", "-u", account, "test", "-r", secret); err == nil {
			t.Fatal("reinstall exposed the protected key")
		}
	}
	// Reinstall must restore the previously active service with its existing
	// authority. Enqueue only after dpkg returns to avoid racing old delivery.
	preUpgrade := root(t, "systemctl", "show", "--property=InvocationID", "--value", service)
	reinstall()
	root(t, "systemctl", "is-enabled", "--quiet", service)
	root(t, "systemctl", "is-active", "--quiet", service)
	if err := plane.enqueueAfterIdle(batch("upgrade")); err != nil {
		t.Fatal(err)
	}
	wait()
	if postUpgrade := root(t, "systemctl", "show", "--property=InvocationID", "--value", service); postUpgrade == preUpgrade {
		t.Fatal("active package reinstall did not replace the running invocation")
	}

	// A stopped but enabled service must not be silently reactivated.
	root(t, "systemctl", "stop", service)
	reinstall()
	root(t, "systemctl", "is-enabled", "--quiet", service)
	if got := root(t, "systemctl", "show", "--property=ActiveState", "--value", service); got != "inactive" {
		t.Fatal("package reinstall restarted an intentionally stopped tunnel")
	}
	if err := plane.enqueueAfterIdle(batch("after-stopped-upgrade")); err != nil {
		t.Fatal(err)
	}
	root(t, "systemctl", "start", service)
	wait()
	t.Log("RDC_SPLIT_INSTALLED_PACKAGE_REINSTALL_PRESERVES_ENROLLMENT_PASS_NONRELEASE")

	// An ordinary desktop process cannot invoke the privileged controls directly.
	beforeControl := root(t, "systemctl", "show", "--property=InvocationID", "--value", service)
	for _, action := range []string{"--start", "--stop", "--restart", "--rotate", "--recover"} {
		if _, err := command(t, "sudo", "-n", "-u", account, "/opt/r-desktop-commander/rdc-linux-enrollment", action); err == nil {
			t.Fatal("unprivileged lifecycle operation succeeded")
		}
	}
	if root(t, "systemctl", "show", "--property=InvocationID", "--value", service) != beforeControl {
		t.Fatal("denied lifecycle operation changed invocation")
	}
	// Exercise the systemd registration contract, not a simulated Polkit approval.
	root(t, "systemctl", "disable", "--now", service)
	root(t, "systemctl", "disable", "--now", "rdc-mcp-relay.socket")
	reinstall()
	if root(t, "systemctl", "show", "--property=ActiveState", "--value", service) != "inactive" ||
		root(t, "systemctl", "show", "--property=UnitFileState", "--value", service) != "disabled" {
		t.Fatal("reinstall changed persistent stop intent")
	}
	if err := plane.enqueueAfterIdle(batch("after-disabled-upgrade")); err != nil {
		t.Fatal(err)
	}
	root(t, "systemctl", "enable", "--now", service)
	wait()
	t.Log("RDC_SPLIT_INSTALLED_DISABLED_REINSTALL_PRESERVES_ENROLLMENT_PASS_NONRELEASE")

	// The root-only test binary shares the production rotation transaction and
	// operates solely against the disposable installed package and fixture plane.
	const rotated = "rdc-synthetic-split-key-rotated"
	const rejected = "rdc-synthetic-split-key-rejected"
	plane.configureRotationKeys(rotated, rejected)
	rotationBinary := filepath.Join(runnerTemp, "rdc-rotation-service-fixture")
	if os.Getenv("JDC_ROTATION_TEST_BINARY") != rotationBinary {
		t.Fatal("exact hosted rotation fixture path required")
	}
	if info, err := os.Lstat(rotationBinary); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		t.Fatal("rotation fixture missing or not executable")
	}
	runRotation := func(scenario, expectedPollKey string) {
		t.Helper()
		before := plane.rotationPollCount(expectedPollKey)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sudo", "-n", "env", "GITHUB_ACTIONS=true", "RUNNER_ENVIRONMENT=github-hosted", "RUNNER_OS=Linux", "GITHUB_REPOSITORY=roymejia2217/RDesktopCommander", "RDC_ROTATION_SCENARIO="+scenario, rotationBinary, "--ignored", "--exact", "activation::tests::hosted_rotation_service_fixture")
		output, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "1 passed; 0 failed") {
			t.Fatalf("rotation fixture %s failed: %v: %s", scenario, err, output)
		}
		if expectedPollKey != "" && plane.rotationPollCount(expectedPollKey) <= before {
			t.Fatalf("rotation fixture %s lacks provider authentication evidence", scenario)
		}
	}
	runRotation("accepted", rotated)
	runRotation("rejected", rejected)
	root(t, "systemctl", "disable", "--now", service)
	root(t, "systemctl", "disable", "--now", socket)
	runRotation("stopped", key)
	if err := plane.enqueueAfterIdle(batch("rotation-before-recovery")); err != nil {
		t.Fatal(err)
	}
	root(t, "systemctl", "enable", "--now", service)
	wait()
	runRotation("recovered", "")
	// Recovery must restore a usable MCP path, not merely the key bytes.
	root(t, "systemctl", "stop", service)
	if err := plane.enqueueAfterIdle(batch("rotation-after-recovery")); err != nil {
		t.Fatal(err)
	}
	root(t, "systemctl", "start", service)
	wait()
	t.Log("RDC_SPLIT_ROTATION_ACCEPTANCE_PASS_NONRELEASE")

	found := map[string]bool{}
	for _, response := range plane.terminalResponses(t) {
		id := response.RequestID
		if !strings.HasSuffix(id, "-read") && !strings.HasSuffix(id, "-deny") && !strings.HasSuffix(id, "-list") {
			continue
		}
		if found[id] || response.ResponseCode != http.StatusOK || response.ResponseType != wiretypes.ResponsePayloadJSONRPC {
			t.Fatal("unexpected terminal response")
		}
		found[id] = true
		var env struct {
			ID     string
			Result struct {
				IsError bool
				Tools   []struct{ Name string }
				Content []struct{ Text string }
			}
		}
		if json.Unmarshal(response.JSONResponse, &env) != nil || env.ID != id {
			t.Fatal("invalid response envelope")
		}
		body := string(response.JSONResponse)
		if strings.Contains(body, key) || strings.Contains(body, rotated) || strings.Contains(body, rejected) {
			t.Fatal("protected key leaked through desktop MCP")
		}
		switch {
		case strings.HasSuffix(id, "-read"):
			if env.Result.IsError || !strings.Contains(body, witnessValue) {
				t.Fatal("ordinary desktop read did not complete")
			}
		case strings.HasSuffix(id, "-deny"):
			if !env.Result.IsError {
				t.Fatal("protected credential read was not denied")
			}
		case strings.HasSuffix(id, "-list"):
			if env.Result.IsError || !strings.Contains(body, `"read_file"`) {
				t.Fatal("missing real MCP tools")
			}
		}
	}
	if len(found) != 21 {
		t.Fatal("missing split MCP round-trip evidence")
	}
	if _, err := os.ReadFile(secret); !errors.Is(err, os.ErrPermission) {
		t.Fatal("protected file accessible to runner")
	}
	t.Log("RDC_SPLIT_INSTALLED_OFFICIAL_TUNNEL_DESKTOP_ROUNDTRIP_PASS_NONRELEASE")
}
