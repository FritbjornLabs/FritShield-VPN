# FritShield VPN (`fritshield-vpn`)

Cross-platform (**Linux** & **Windows 10**) TypeScript one-button WireGuard VPN controller and strictly loopback (`127.0.0.1:8790`) Web UI.

## Privacy & Security Architecture
- **Zero Personal Data in Git**: All hub IPs, keys, and `.conf` files live strictly in gitignored `.env` / `config.local.json`.
- **Loopback-Only + Ephemeral In-Memory Token**: Binds strictly to `127.0.0.1` (refuses non-loopback hosts), validates `Host`/`Origin` headers, and uses an in-memory `X-VPN-Token` (never written to disk).
- **Cross-Platform WireGuard Control**:
  - **Linux**: Uses `wg-quick up/down` (via `pkexec` when unprivileged) and `wg show`.
  - **Windows 10**: Uses `wireguard.exe /installtunnelservice` and `/uninstalltunnelservice` plus `wg.exe show`.

## Quick Start

```bash
cp .env.example .env
# Edit .env locally with your hub IP/key and local WireGuard config path
npm install
npm run build
npm start
# Open http://127.0.0.1:8790/ and click "Connect VPN"
```
