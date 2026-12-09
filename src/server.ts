import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, VpnConfig } from "./config.js";
import { WireGuardController } from "./wireguard.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "../../public");

export function createVpnServer(cfg: VpnConfig, controller: WireGuardController): {
  server: http.Server;
  apiToken: string;
} {
  const apiToken = crypto.randomBytes(32).toString("base64url");
  const allowedHosts = new Set([
    `${cfg.bindHost}:${cfg.port}`,
    `127.0.0.1:${cfg.port}`,
    `localhost:${cfg.port}`,
    `[::1]:${cfg.port}`,
  ]);
  const allowedOrigins = new Set([
    `http://${cfg.bindHost}:${cfg.port}`,
    `http://127.0.0.1:${cfg.port}`,
    `http://localhost:${cfg.port}`,
    `http://[::1]:${cfg.port}`,
  ]);

  const sendJson = (res: http.ServerResponse, status: number, body: unknown): void => {
    const payload = Buffer.from(JSON.stringify(body), "utf8");
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": payload.length,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
    });
    res.end(payload);
  };

  const server = http.createServer(async (req, res) => {
    const peer = req.socket.remoteAddress ?? "";
    if (!["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(peer)) {
      sendJson(res, 403, { error: "Loopback connections only." });
      return;
    }

    const hostHdr = (req.headers.host ?? "").trim().toLowerCase();
    if (!hostHdr || !allowedHosts.has(hostHdr)) {
      sendJson(res, 403, { error: "Invalid Host header." });
      return;
    }

    const urlPath = (req.url ?? "/").split("?")[0];

    if (req.method === "GET" && (urlPath === "/" || urlPath === "/index.html")) {
      const htmlPath = path.join(PUBLIC_DIR, "index.html");
      const html = fs.readFileSync(htmlPath, "utf8").replace("__VPN_TOKEN__", apiToken);
      const buf = Buffer.from(html, "utf8");
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": buf.length,
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
      });
      res.end(buf);
      return;
    }

    if (req.method === "GET" && urlPath === "/api/v1/vpn/status") {
      const status = await controller.getStatus();
      sendJson(res, 200, status);
      return;
    }

    if (req.method === "POST" && (urlPath === "/api/v1/vpn/connect" || urlPath === "/api/v1/vpn/disconnect")) {
      const origin = (req.headers.origin ?? "").trim().toLowerCase();
      if (origin && !allowedOrigins.has(origin)) {
        sendJson(res, 403, { error: "Cross-origin POST rejected." });
        return;
      }
      const tokenHdr = String(req.headers["x-vpn-token"] ?? "").trim();
      const expected = Buffer.from(apiToken, "utf8");
      const provided = Buffer.from(tokenHdr, "utf8");
      if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
        sendJson(res, 401, { error: "Missing or invalid X-VPN-Token." });
        return;
      }

      const result = urlPath.endsWith("/connect")
        ? await controller.connect()
        : await controller.disconnect();
      sendJson(res, result.ok ? 200 : 500, result);
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  });

  return { server, apiToken };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const cfg = loadConfig();
  const controller = new WireGuardController(cfg);
  const { server } = createVpnServer(cfg, controller);
  server.listen(cfg.port, cfg.bindHost, () => {
    console.log(`[fritshield-vpn] Loopback UI active at http://${cfg.bindHost}:${cfg.port}/ (tunnel=${cfg.tunnelName})`);
  });
}
