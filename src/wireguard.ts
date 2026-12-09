import { execFile } from "node:child_process";
import fs from "node:fs";
import { promisify } from "node:util";
import { VpnConfig, validateTunnelName } from "./config.js";

const execFileAsync = promisify(execFile);

export interface ExecResult {
  code: number;
  stdout: string;
  stderr: string;
}

export type CommandRunner = (bin: string, args: string[]) => Promise<ExecResult>;

export const defaultCommandRunner: CommandRunner = async (bin, args) => {
  try {
    const { stdout, stderr } = await execFileAsync(bin, args, { timeout: 15000 });
    return { code: 0, stdout: String(stdout ?? ""), stderr: String(stderr ?? "") };
  } catch (err: unknown) {
    const e = err as { code?: number; stdout?: string; stderr?: string; message?: string };
    return {
      code: typeof e.code === "number" ? e.code : 1,
      stdout: String(e.stdout ?? ""),
      stderr: String(e.stderr ?? e.message ?? ""),
    };
  }
};

export interface VpnStatus {
  platform: string;
  tunnelName: string;
  connected: boolean;
  hubEndpoint: string;
  allowedIps: string;
  details: string;
}

export class WireGuardController {
  private readonly cfg: VpnConfig;
  private readonly runner: CommandRunner;
  private readonly platform: NodeJS.Platform;

  constructor(cfg: VpnConfig, runner: CommandRunner = defaultCommandRunner, platform: NodeJS.Platform = process.platform) {
    this.cfg = cfg;
    this.runner = runner;
    this.platform = platform;
  }

  async getStatus(): Promise<VpnStatus> {
    const tunnel = validateTunnelName(this.cfg.tunnelName);
    let connected = false;
    let details = "Disconnected";

    if (this.platform === "linux") {
      if (fs.existsSync(`/sys/class/net/${tunnel}`)) {
        connected = true;
        details = `Interface ${tunnel} is UP`;
      } else {
        const res = await this.runner("wg", ["show", tunnel]);
        if (res.code === 0 && res.stdout.trim()) {
          connected = true;
          details = res.stdout.trim().split("\n")[0] ?? "Connected";
        }
      }
    } else if (this.platform === "win32") {
      const res = await this.runner("wg.exe", ["show", tunnel]);
      if (res.code === 0 && res.stdout.trim()) {
        connected = true;
        details = res.stdout.trim().split("\n")[0] ?? "Connected";
      }
    } else {
      const res = await this.runner("wg", ["show", tunnel]);
      if (res.code === 0 && res.stdout.trim()) {
        connected = true;
        details = res.stdout.trim().split("\n")[0] ?? "Connected";
      }
    }

    return {
      platform: this.platform,
      tunnelName: tunnel,
      connected,
      hubEndpoint: `${this.cfg.hubEndpointHost}:${this.cfg.hubEndpointPort}`,
      allowedIps: this.cfg.allowedIps,
      details,
    };
  }

  async connect(): Promise<{ ok: boolean; message: string; status: VpnStatus }> {
    const tunnel = validateTunnelName(this.cfg.tunnelName);
    let res: ExecResult;

    if (this.platform === "win32") {
      if (!this.cfg.configPath) {
        return {
          ok: false,
          message: "WG_CONFIG_PATH must be set in .env on Windows 10 to install the WireGuard tunnel service.",
          status: await this.getStatus(),
        };
      }
      res = await this.runner("wireguard.exe", ["/installtunnelservice", this.cfg.configPath]);
    } else if (this.platform === "linux") {
      const target = this.cfg.configPath || tunnel;
      const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
      res = isRoot
        ? await this.runner("wg-quick", ["up", target])
        : await this.runner("pkexec", ["/usr/bin/wg-quick", "up", target]);
    } else {
      res = await this.runner("wg-quick", ["up", this.cfg.configPath || tunnel]);
    }

    const status = await this.getStatus();
    return {
      ok: res.code === 0,
      message: res.code === 0 ? `Tunnel '${tunnel}' connected.` : (res.stderr || res.stdout || "Failed to connect tunnel.").trim(),
      status,
    };
  }

  async disconnect(): Promise<{ ok: boolean; message: string; status: VpnStatus }> {
    const tunnel = validateTunnelName(this.cfg.tunnelName);
    let res: ExecResult;

    if (this.platform === "win32") {
      res = await this.runner("wireguard.exe", ["/uninstalltunnelservice", tunnel]);
    } else if (this.platform === "linux") {
      const target = this.cfg.configPath || tunnel;
      const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
      res = isRoot
        ? await this.runner("wg-quick", ["down", target])
        : await this.runner("pkexec", ["/usr/bin/wg-quick", "down", target]);
    } else {
      res = await this.runner("wg-quick", ["down", this.cfg.configPath || tunnel]);
    }

    const status = await this.getStatus();
    return {
      ok: res.code === 0,
      message: res.code === 0 ? `Tunnel '${tunnel}' disconnected.` : (res.stderr || res.stdout || "Failed to disconnect tunnel.").trim(),
      status,
    };
  }
}
