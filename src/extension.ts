/**
 * QuantumSBOM — Pure VS Code Extension (no Python backend)
 * All logic runs in the extension host; webview communicates via postMessage.
 */
import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';

import { resolveManifest } from './resolver';
import { buildSbom } from './sbomBuilder';
import { generateKeys, signSbom, verifySbom, simulateTamper } from './cryptoEngine';
import { scanVulnerabilities } from './vulnScanner';

let panel: vscode.WebviewPanel | undefined;
let statusBar: vscode.StatusBarItem;

export function activate(context: vscode.ExtensionContext) {
  statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.text = '$(shield) QuantumSBOM';
  statusBar.tooltip = 'Open QuantumSBOM Panel';
  statusBar.command = 'quantumsbom.open';
  statusBar.show();
  context.subscriptions.push(statusBar);

  context.subscriptions.push(
    vscode.commands.registerCommand('quantumsbom.open', () => openPanel(context))
  );
}

// ── Panel ──────────────────────────────────────────────────

function openPanel(context: vscode.ExtensionContext) {
  if (panel) { panel.reveal(vscode.ViewColumn.One); return; }

  panel = vscode.window.createWebviewPanel(
    'quantumsbom', 'QuantumSBOM', vscode.ViewColumn.One,
    {
      enableScripts: true,
      retainContextWhenHidden: true,
      localResourceRoots: [vscode.Uri.file(path.join(context.extensionPath, 'src', 'webview'))],
    }
  );

  panel.webview.html = buildHtml(panel.webview, context.extensionPath);

  panel.webview.onDidReceiveMessage(
    msg => handleMessage(msg, panel!),
    undefined,
    context.subscriptions
  );

  panel.onDidDispose(() => { panel = undefined; }, null, context.subscriptions);
}

// ── Message handler ────────────────────────────────────────

async function handleMessage(msg: any, p: vscode.WebviewPanel) {
  try {
    switch (msg.type) {

      case 'resolve': {
        statusBar.text = '$(sync~spin) QuantumSBOM [resolving…]';
        const result = await resolveManifest(msg.manifestType, msg.content);
        const sbom = buildSbom(result.components, msg.projectName || 'my-project');
        p.webview.postMessage({
          type: 'resolveResult',
          components: result.components,
          warnings: result.warnings,
          sbom,
        });
        statusBar.text = '$(shield) QuantumSBOM';
        break;
      }

      case 'webviewReady': {
        // Webview JS has loaded — immediately confirm the connection
        p.webview.postMessage({ type: 'ready' });
        break;
      }

      case 'keygen': {
        const keys = await generateKeys();
        p.webview.postMessage({ type: 'keygenResult', ...keys });
        break;
      }

      case 'sign': {
        const sig = signSbom(msg.sessionId, msg.sbom);
        p.webview.postMessage({ type: 'signResult', ...sig });
        break;
      }

      case 'verify': {
        const v = verifySbom(msg.sessionId, msg.sbom, msg.ed25519Sig, msg.mldsaSig);
        p.webview.postMessage({ type: 'verifyResult', ...v });
        break;
      }

      case 'tamper': {
        const t = simulateTamper(msg.sessionId, msg.sbom);
        p.webview.postMessage({ type: 'tamperResult', ...t });
        break;
      }

      case 'scan': {
        statusBar.text = '$(sync~spin) QuantumSBOM [scanning CVEs…]';
        const scan = await scanVulnerabilities(msg.components);
        p.webview.postMessage({ type: 'scanResult', ...scan });
        statusBar.text = '$(shield) QuantumSBOM';
        break;
      }

      case 'saveSbom': {
        const uri = await vscode.window.showSaveDialog({
          defaultUri: vscode.Uri.file('sbom.json'),
          filters: { 'JSON (CycloneDX SBOM)': ['json'] },
          title: 'Save CycloneDX SBOM',
        });
        if (uri) {
          const content = JSON.stringify(msg.sbom, null, 2);
          await vscode.workspace.fs.writeFile(uri, Buffer.from(content, 'utf8'));
          p.webview.postMessage({ type: 'savedSbom', path: uri.fsPath });
          vscode.window.showInformationMessage(`SBOM saved to ${uri.fsPath}`);
        }
        break;
      }

      case 'copyToClipboard':
        vscode.env.clipboard.writeText(msg.text);
        vscode.window.showInformationMessage('Copied to clipboard.');
        break;
    }
  } catch (err: any) {
    p.webview.postMessage({ type: 'error', source: msg.type, detail: err.message });
    statusBar.text = '$(shield) QuantumSBOM';
  }
}

// ── HTML builder ───────────────────────────────────────────

function buildHtml(webview: vscode.Webview, extPath: string): string {
  const webviewDir = path.join(extPath, 'src', 'webview');
  let html = fs.readFileSync(path.join(webviewDir, 'index.html'), 'utf8');
  const cssUri = webview.asWebviewUri(vscode.Uri.file(path.join(webviewDir, 'style.css')));
  const jsUri  = webview.asWebviewUri(vscode.Uri.file(path.join(webviewDir, 'main.js')));
  return html
    .replace(/{{CSP_SOURCE}}/g, webview.cspSource)
    .replace('{{CSS_URI}}', cssUri.toString())
    .replace(/{{JS_URI}}/g, jsUri.toString());
}

export function deactivate() {
  statusBar?.dispose();
}
