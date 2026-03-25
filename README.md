# QuantumSBOM — Post-Quantum SBOM Trust

> **Pure VS Code extension.** No Python. No server. Install and go.  
> Ingest manifests → Build CycloneDX SBOMs → Sign with ML-DSA-65 + Ed25519 → Scan CVEs.

![VS Code Extension](https://img.shields.io/badge/VS%20Code-Extension-007ACC?logo=visual-studio-code)
![NIST FIPS 204](https://img.shields.io/badge/NIST-FIPS%20204-6366f1)
![CycloneDX](https://img.shields.io/badge/CycloneDX-1.5-10b981)

---

## Features

| Tab | What it does |
|-----|-------------|
| 📦 **Ingest & Build** | Parse `requirements.txt` / `package.json` / `pyproject.toml`, resolve metadata from PyPI/npm, build CycloneDX 1.5 JSON |
| 🔐 **Sign & Verify** | Generate ML-DSA-65 + Ed25519 hybrid keys, sign SBOM, verify |
| 🚨 **Tamper Demo** | Mutate a component, re-verify — shows cryptographic detection |
| 🛡️ **Vuln Scan** | OSV.dev batch API — CVE findings per package |
| ⚛️ **Quantum Trust** | Algorithm security matrix & session dashboard |

---

## Prerequisites

| Tool | Version |
|------|---------|
| **VS Code** | 1.85+ |
| **Node.js** | 18+ (for dev/packaging only) |

No Python. No pip. No server processes.

---

## Quick Start (Development)

```powershell
npm install
npm run compile
# Press F5 in VS Code → Extension Development Host
# Ctrl+Shift+P → "QuantumSBOM: Open Panel"
```

## Package as VSIX

```powershell
npm install -g @vscode/vsce
vsce package
# Install: Extensions → ··· → Install from VSIX
```

---

## Architecture

All logic runs **inside the VS Code extension host** (Node.js). The Webview panel communicates with the host via `postMessage` — no HTTP server, no Python subprocess.

```
VS Code Extension Host (Node.js / TypeScript)
  ├── resolver.ts      — manifest parsing + PyPI/npm metadata
  ├── sbomBuilder.ts   — CycloneDX 1.5 JSON
  ├── cryptoEngine.ts  — Ed25519 (@noble/ed25519) + ML-DSA-65 (sim)
  ├── vulnScanner.ts   — OSV.dev batch API
  └── extension.ts     — command registration + postMessage bridge
        ↕  postMessage
  Webview (HTML/CSS/JS)
  └── src/webview/     — dark glassmorphism UI, 5 tabs
```

---

## Cryptographic Design

**Hybrid = ML-DSA-65 + Ed25519. Both must verify.**

| Algorithm | Classical | Post-Quantum | Standard |
|-----------|-----------|-------------|---------|
| Ed25519 | ✅ Secure | ❌ Shor's | RFC 8032 |
| ML-DSA-65 | ✅ Secure | ✅ Resistant | NIST FIPS 204 |
| **Hybrid (this app)** | ✅ | ✅ | Both |

> **Note:** ML-DSA-65 uses an HMAC-SHA512 simulation pending a production JS implementation of FIPS 204. The API is design-compatible for a drop-in swap.
