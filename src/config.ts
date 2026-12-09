import fs from "node:fs";
import path from "node:path";

export interface VpnConfig {
  bindHost: string;
  port: number;
  tunnelName: string;
  configPath: string;
  hubEndpointHost: string;
  hubEndpointPort: number;
  allowedIps: string;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);
const TUNNEL_NAME_RE = /^[a-zA-Z0-9_-]{1,15}$/;

export function validateLoopbackHost(host: string): string {
  const cleaned = (host || "").trim().toLowerCase();
  if (!LOOPBACK_HOSTS.has(cleaned)) {
    throw new Error(`Refusing non-loopback bind host '${host}'.`);
  }
  return cleaned;
}

export function validateTunnelName(name: string): string {
  const cleaned = (name || "").trim();
  if (!TUNNEL_NAME_RE.test(cleaned)) {
    throw new Error(`Invalid WireGuard tunnel name '${name}' (must match ^[a-zA-Z0-9_-]{1,15}$).`);
  }
  return cleaned;
}

export function loadDotEnv(envPath: string): Record<string, string> {
  const result: Record<string, string> = {};
  if (!fs.existsSync(envPath)) return result;
  const raw = fs.readFileSync(envPath, "utf8");
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    result[key] = val;
  }
  return result;
}

export function loadConfig(cwd: string = process.cwd()): VpnConfig {
  const fileEnv = loadDotEnv(path.join(cwd, ".env"));
  const get = (k: string, fallback = ""): string => process.env[k] ?? fileEnv[k] ?? fallback;

  const bindHost = validateLoopbackHost(get("VPN_BIND_HOST", "127.0.0.1"));
  const port = Number.parseInt(get("VPN_PORT", "8790"), 10);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error(`Port must be between 1024 and 65535, got ${port}`);
  }
  const tunnelName = validateTunnelName(get("WG_TUNNEL_NAME", "wg0"));
  const hubPort = Number.parseInt(get("HUB_ENDPOINT_PORT", "51820"), 10);
  return {
    bindHost,
    port,
    tunnelName,
    configPath: get("WG_CONFIG_PATH", ""),
    hubEndpointHost: get("HUB_ENDPOINT_HOST", "unconfigured"),
    hubEndpointPort: Number.isInteger(hubPort) && hubPort > 0 && hubPort <= 65535 ? hubPort : 51820,
    allowedIps: get("ALLOWED_IPS", "10.88.0.0/24"),
  };
}
