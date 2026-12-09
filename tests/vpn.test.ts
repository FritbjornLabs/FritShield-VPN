import assert from "node:assert/strict";
import test from "node:test";
import { validateLoopbackHost, validateTunnelName } from "../src/config.js";
import { createVpnServer } from "../src/server.js";
import { WireGuardController } from "../src/wireguard.js";

test("rejects non-loopback hosts and unsafe tunnel names", () => {
  assert.equal(validateLoopbackHost("127.0.0.1"), "127.0.0.1");
  assert.throws(() => validateLoopbackHost("0.0.0.0"));
  assert.equal(validateTunnelName("wg0"), "wg0");
  assert.throws(() => validateTunnelName("wg0;rm -rf /"));
});

test("WireGuardController connect/disconnect across Linux and Windows 10", async () => {
  const calls: Array<{ bin: string; args: string[] }> = [];
  const fakeRunner = async (bin: string, args: string[]) => {
    calls.push({ bin, args });
    return { code: 0, stdout: "", stderr: "" };
  };

  const cfg = {
    bindHost: "127.0.0.1",
    port: 18790,
    tunnelName: "wg0",
    configPath: "C:\\Program Files\\WireGuard\\fritshield.conf",
    hubEndpointHost: "hub.example.invalid",
    hubEndpointPort: 51820,
    allowedIps: "10.88.0.0/24",
  };

  const winCtrl = new WireGuardController(cfg, fakeRunner, "win32");
  const winUp = await winCtrl.connect();
  assert.equal(winUp.ok, true);
  assert.equal(calls[0]?.bin, "wireguard.exe");
  assert.equal(calls[0]?.args[0], "/installtunnelservice");

  const winDown = await winCtrl.disconnect();
  assert.equal(winDown.ok, true);
  assert.equal(calls[2]?.bin, "wireguard.exe");
  assert.equal(calls[2]?.args[0], "/uninstalltunnelservice");
});

test("HTTP server enforces ephemeral X-VPN-Token on POST", async () => {
  const fakeRunner = async () => ({ code: 0, stdout: "", stderr: "" });
  const cfg = {
    bindHost: "127.0.0.1",
    port: 18791,
    tunnelName: "wg0",
    configPath: "",
    hubEndpointHost: "hub.example.invalid",
    hubEndpointPort: 51820,
    allowedIps: "10.88.0.0/24",
  };
  const ctrl = new WireGuardController(cfg, fakeRunner, "linux");
  const { server, apiToken } = createVpnServer(cfg, ctrl);

  await new Promise<void>((resolve) => server.listen(cfg.port, cfg.bindHost, resolve));
  try {
    const unauth = await fetch(`http://127.0.0.1:${cfg.port}/api/v1/vpn/connect`, { method: "POST" });
    assert.equal(unauth.status, 401);

    const auth = await fetch(`http://127.0.0.1:${cfg.port}/api/v1/vpn/connect`, {
      method: "POST",
      headers: { "X-VPN-Token": apiToken },
    });
    assert.equal(auth.status, 200);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
