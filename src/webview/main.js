/**
 * QuantumSBOM Webview — main.js (postMessage edition)
 * All communication goes through vscode.postMessage / window.addEventListener('message')
 * No HTTP fetch to a backend server.
 */
(function () {
  'use strict';

  const vscode = acquireVsCodeApi();

  // ── State ──
  const state = {
    sessionId: null,
    sbom: null,
    components: [],
    ed25519Sig: null,
    mldsaSig: null,
    signCount: 0,
    verifyCount: 0,
    vulnTotal: 0,
    isTampered: false,
  };

  // ── Utilities ──
  function post(type, payload = {}) {
    vscode.postMessage({ type, ...payload });
  }

  function showAlert(id, type, html) {
    const el = document.getElementById(id);
    if (!el) return;
    const icons = { success: '✅', error: '❌', warning: '⚠️', info: 'ℹ️' };
    el.className = `alert alert-${type}`;
    el.innerHTML = `<span class="alert-icon">${icons[type]}</span><div>${html}</div>`;
    el.classList.remove('hidden');
  }
  function hideAlert(id) {
    const el = document.getElementById(id);
    if (el) el.classList.add('hidden');
  }
  function setLoading(btnId, on) {
    const btn = document.getElementById(btnId);
    if (!btn) return;
    btn.disabled = on;
    btn.classList.toggle('loading', on);
  }
  function setStat(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  }
  function showEl(id, show = true) {
    const el = document.getElementById(id);
    if (el) el.style.display = show ? '' : 'none';
  }

  // ── Tab switching ──
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`tab-${btn.dataset.tab}`)?.classList.add('active');
      if (btn.dataset.tab === 'trust') updateTrustDashboard();
    });
  });

  // ══════════════════════════════════════
  // Ingest & Build
  // ══════════════════════════════════════
  document.getElementById('btnResolve').addEventListener('click', () => {
    const content = document.getElementById('manifestContent').value.trim();
    if (!content) { showAlert('resolveAlert', 'warning', 'Please paste manifest content first.'); return; }
    hideAlert('resolveAlert');
    setLoading('btnResolve', true);
    post('resolve', {
      manifestType: document.getElementById('manifestType').value,
      content,
      projectName: document.getElementById('projectName').value.trim() || 'my-project',
    });
  });

  document.getElementById('btnClearIngest').addEventListener('click', () => {
    document.getElementById('manifestContent').value = '';
    document.getElementById('componentList').innerHTML =
      `<div class="empty-state"><div class="empty-icon">📦</div><div class="empty-text">No components resolved yet</div></div>`;
    setStat('statComponents', '—'); setStat('statWarnings', '—');
    showEl('sbomCard', false); hideAlert('resolveAlert');
    state.sbom = null; state.components = [];
  });

  document.getElementById('btnCopySBOM').addEventListener('click', () => {
    if (state.sbom) post('copyToClipboard', { text: JSON.stringify(state.sbom, null, 2) });
  });

  document.getElementById('btnSaveSBOM').addEventListener('click', () => {
    if (state.sbom) post('saveSbom', { sbom: state.sbom });
  });

  // ══════════════════════════════════════
  // Sign & Verify
  // ══════════════════════════════════════
  document.getElementById('btnKeygen').addEventListener('click', () => {
    hideAlert('keygenAlert');
    setLoading('btnKeygen', true);
    post('keygen');
  });

  document.getElementById('btnSign').addEventListener('click', () => {
    if (!state.sbom) { showAlert('signAlert', 'warning', 'Build an SBOM first.'); return; }
    if (!state.sessionId) { showAlert('signAlert', 'warning', 'Generate keys first.'); return; }
    hideAlert('signAlert');
    setLoading('btnSign', true);
    post('sign', { sessionId: state.sessionId, sbom: state.sbom });
  });

  document.getElementById('btnVerify').addEventListener('click', () => {
    if (!state.ed25519Sig) { showAlert('signAlert', 'warning', 'Sign the SBOM first.'); return; }
    setLoading('btnVerify', true);
    hideAlert('signAlert');
    post('verify', {
      sessionId: state.sessionId,
      sbom: state.sbom,
      ed25519Sig: state.ed25519Sig,
      mldsaSig: state.mldsaSig,
    });
  });

  // ══════════════════════════════════════
  // Tamper Demo
  // ══════════════════════════════════════
  document.getElementById('btnTamper').addEventListener('click', () => {
    if (!state.sbom || !state.sessionId || !state.ed25519Sig) {
      showAlert('tamperAlert', 'warning', 'Build, key-generate, and sign first.'); return;
    }
    hideAlert('tamperAlert');
    setLoading('btnTamper', true);
    post('tamper', { sessionId: state.sessionId, sbom: state.sbom });
  });

  // ══════════════════════════════════════
  // Vuln Scan
  // ══════════════════════════════════════
  document.getElementById('btnScan').addEventListener('click', () => {
    if (!state.components.length) {
      showAlert('scanAlert', 'warning', 'Resolve components first.'); return;
    }
    if (state.isTampered) {
      showAlert('scanAlert', 'error',
        '<strong>⚠️ SBOM Integrity Compromised</strong> — This SBOM failed cryptographic verification ' +
        '(tamper detected). Scan results below are based on a modified component list and <strong>cannot be trusted</strong>. ' +
        'Re-ingest and re-sign a clean SBOM before relying on these results.');
    } else {
      hideAlert('scanAlert');
    }
    setLoading('btnScan', true);
    post('scan', { components: state.components });
  });

  // ══════════════════════════════════════
  // Message handler (from extension host)
  // ══════════════════════════════════════
  window.addEventListener('message', event => {
    const msg = event.data;

    if (msg.type === 'error') {
      const alertMap = {
        resolve: 'resolveAlert', keygen: 'keygenAlert', sign: 'signAlert',
        verify: 'signAlert', tamper: 'tamperAlert', scan: 'scanAlert',
      };
      const alertId = alertMap[msg.source] || 'resolveAlert';
      showAlert(alertId, 'error', msg.detail);
      // Un-load all buttons
      ['btnResolve','btnKeygen','btnSign','btnVerify','btnTamper','btnScan']
        .forEach(id => setLoading(id, false));
      return;
    }

    switch (msg.type) {

      case 'ready': {
        const badge = document.getElementById('statusBadge');
        if (badge) {
          badge.textContent = ' Ready';
          badge.classList.remove('offline');
        }
        break;
      }

      case 'resolveResult': {
        setLoading('btnResolve', false);
        state.components = msg.components;
        state.sbom = msg.sbom;
        setStat('statComponents', msg.components.length);
        setStat('statWarnings', msg.warnings.length);

        const listEl = document.getElementById('componentList');
        if (!msg.components.length) {
          listEl.innerHTML = `<div class="empty-state"><div class="empty-icon">⚠️</div><div class="empty-text">No components resolved. Check manifest format.</div></div>`;
        } else {
          listEl.innerHTML = msg.components.map(c => `
            <div style="display:flex;align-items:center;gap:8px;padding:8px 0;border-bottom:1px solid var(--border)">
              <div style="flex:1;min-width:0">
                <div style="font-weight:600;font-size:12px;color:var(--text-primary)">${c.name}</div>
                <div style="font-size:11px;color:var(--text-muted);font-family:var(--font-mono)">${c.purl}</div>
              </div>
              <span class="chip chip-cyan" style="font-family:var(--font-mono)">${c.version}</span>
              <span class="chip chip-violet">${c.ecosystem}</span>
            </div>`).join('');
        }

        document.getElementById('sbomOutput').textContent = JSON.stringify(msg.sbom, null, 2);
        showEl('sbomCard', true);
        document.getElementById('btnScan').disabled = false;
        document.getElementById('btnSign').disabled = !state.sessionId;

        if (msg.warnings.length) {
          showAlert('resolveAlert', 'warning', `${msg.warnings.length} package(s) could not be resolved: ${msg.warnings.slice(0,3).join(', ')}`);
        } else {
          showAlert('resolveAlert', 'success', `✅ Resolved ${msg.components.length} component(s). CycloneDX 1.5 SBOM built. Serial: <code>${msg.sbom.serialNumber?.slice(0,30)}…</code>`);
        }
        break;
      }

      case 'keygenResult': {
        setLoading('btnKeygen', false);
        state.sessionId = msg.sessionId;
        document.getElementById('ed25519PubKey').textContent = msg.ed25519PublicKey;
        document.getElementById('mldsaPubKey').textContent = msg.mldsaPublicKey;
        document.getElementById('keyAlgorithm').textContent = msg.algorithm;
        document.getElementById('keysDisplay').style.display = 'flex';
        showAlert('keygenAlert', 'success', `Keypair ready. Session: <code>${msg.sessionId}</code>`);
        document.getElementById('btnSign').disabled = !state.sbom;
        document.getElementById('btnTamper').disabled = true;
        break;
      }

      case 'signResult': {
        setLoading('btnSign', false);
        state.ed25519Sig = msg.ed25519Signature;
        state.mldsaSig = msg.mldsaSignature;
        state.signCount++;

        document.getElementById('sigHash').innerHTML =
          `<div style="font-size:11px;color:var(--text-muted)">SHA-256 of canonical SBOM:</div>
           <div style="font-family:var(--font-mono);font-size:11px;color:var(--accent-cyan);word-break:break-all;margin-top:4px">${msg.payloadHash}</div>`;
        document.getElementById('sigEd25519').textContent = msg.ed25519Signature;
        document.getElementById('sigMlDsa').textContent = msg.mldsaSignature;
        showEl('signaturesCard', true);
        document.getElementById('btnVerify').disabled = false;
        document.getElementById('btnTamper').disabled = false;
        showAlert('signAlert', 'success', `SBOM signed with ${msg.algorithm}`);
        break;
      }

      case 'verifyResult': {
        setLoading('btnVerify', false);
        state.verifyCount++;
        showEl('verifyResultCard', true);
        document.getElementById('statEd25519').querySelector('.stat-value').textContent = msg.ed25519Ok ? '✅' : '❌';
        document.getElementById('statMlDsa').querySelector('.stat-value').textContent = msg.mldsaOk ? '✅' : '❌';
        document.getElementById('verifyAlert').innerHTML =
          `<div class="alert ${msg.valid ? 'alert-success' : 'alert-error'}">
            <span class="alert-icon">${msg.valid ? '✅' : '❌'}</span>
            <div>${msg.detail}</div>
          </div>`;
        break;
      }

      case 'tamperResult': {
        setLoading('btnTamper', false);
        const r = msg.verifyResult;
        // Mark SBOM as tampered so Vuln Scan can warn about untrusted results
        if (!r.valid) { state.isTampered = true; }
        document.getElementById('tamperResultCard').innerHTML = `
          <div class="alert ${r.valid ? 'alert-success' : 'alert-error'}">
            <span class="alert-icon">${r.valid ? '✅' : '❌'}</span>
            <div><strong>Tamper:</strong> ${msg.tamperDescription}<br/><strong>Verification:</strong> ${r.detail}</div>
          </div>
          <div class="grid-2" style="margin-top:12px">
            <div class="stat-card"><div class="stat-value">${r.ed25519Ok ? '✅' : '❌'}</div><div class="stat-label">Ed25519</div></div>
            <div class="stat-card"><div class="stat-value">${r.mldsaOk ? '✅' : '❌'}</div><div class="stat-label">ML-DSA-65</div></div>
          </div>`;
        document.getElementById('tamperedSbomOutput').textContent = JSON.stringify(msg.tamperedSbom, null, 2);
        showEl('tamperedSbomCard', true);
        break;
      }

      case 'scanResult': {
        setLoading('btnScan', false);
        state.vulnTotal = msg.totalVulns;
        let critical = 0, high = 0;
        msg.results.forEach(r => r.vulns.forEach(v => {
          if (v.severity === 'CRITICAL') critical++;
          if (v.severity === 'HIGH') high++;
        }));
        showEl('vulnStats', true);
        setStat('statScanned', msg.results.length);
        setStat('statVulnTotal', msg.totalVulns);
        setStat('statCritical', critical);
        setStat('statHigh', high);

        if (msg.totalVulns === 0) {
          showEl('vulnTableCard', false); showEl('vulnCleanCard', true);
        } else {
          showEl('vulnCleanCard', false); showEl('vulnTableCard', true);
          const rows = [];
          msg.results.forEach(comp => comp.vulns.forEach(v => {
            rows.push(`<tr>
              <td><span class="pkg-name">${comp.name}</span></td>
              <td style="font-family:var(--font-mono);font-size:11px">${comp.version}</td>
              <td><span class="vuln-id">${v.id}</span></td>
              <td><span class="sev-badge sev-${v.severity}">${v.severity}</span></td>
              <td style="max-width:280px">${v.summary.slice(0,120)}${v.summary.length>120?'…':''}</td>
            </tr>`);
          }));
          document.getElementById('vulnTableBody').innerHTML = rows.join('');
          showAlert('scanAlert', 'warning', `Found ${msg.totalVulns} vulnerability/ies. ${critical} CRITICAL, ${high} HIGH.`);
        }
        break;
      }
      case 'savedSbom': {
        showAlert('resolveAlert', 'success', `💾 SBOM saved to <code>${msg.path}</code>`);
        break;
      }
    }
  });

  // ── Quantum Trust Dashboard ──
  function updateTrustDashboard() {
    setStat('trustSigned', state.signCount);
    setStat('trustVerified', state.verifyCount);
    setStat('trustComponents', state.components.length || '—');
    setStat('trustVulns', state.vulnTotal || '—');

    const infoEl = document.getElementById('trustSessionInfo');
    if (state.sessionId) {
      infoEl.innerHTML = `
        <div class="key-grid">
          <div class="key-item">
            <div class="key-label"><span class="key-dot ed25519"></span> Session ID</div>
            <div class="key-value">${state.sessionId}</div>
          </div>
          <div class="key-item">
            <div class="key-label">📊 Algorithm</div>
            <div class="key-value">${document.getElementById('keyAlgorithm')?.textContent || 'N/A'}</div>
          </div>
          <div class="key-item">
            <div class="key-label">📦 Components</div>
            <div class="key-value">${state.components.length} package(s) resolved</div>
          </div>
          <div class="key-item">
            <div class="key-label">🔐 SBOM Signed</div>
            <div class="key-value">${state.ed25519Sig ? '✅ Yes — hybrid signatures present' : '❌ Not yet signed'}</div>
          </div>
        </div>`;
    } else {
      infoEl.innerHTML = `<div class="empty-state"><div class="empty-icon">❓</div><div class="empty-text">No session active yet. Generate keys to start.</div></div>`;
    }
  }

  // ── Signal the extension host that JS is loaded and listeners are ready ──
  // The extension will respond with { type: 'ready' } which flips the badge
  post('webviewReady');

})();
