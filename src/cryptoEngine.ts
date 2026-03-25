/**
 * Hybrid crypto engine — TypeScript.
 * Ed25519 via @noble/ed25519  +  ML-DSA-65 simulation via HMAC-SHA512
 * (A production JS ML-DSA library does not yet exist; the simulation
 *  demonstrates the hybrid workflow and will be swappable when one ships.)
 */
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { sha256 } from '@noble/hashes/sha256';
import { hmac } from '@noble/hashes/hmac';
import { randomBytes } from 'crypto';

// noble/ed25519 v2 requires sha512 for async operations
ed.etc.sha512Sync = (...msgs: Uint8Array[]) => sha512(ed.etc.concatBytes(...msgs));

// ── Types ──────────────────────────────────────────────────

export interface KeyBundle {
  sessionId: string;
  ed25519PrivKey: Uint8Array;   // 32 bytes
  ed25519PubKey: Uint8Array;    // 32 bytes
  mldsaPrivKey: Uint8Array;     // 32-byte seed (simulated)
  mldsaPubKey: Uint8Array;      // 32-byte "pub" (simulated)
  algorithm: string;
  lastSbomBytes?: Uint8Array;
  lastEd25519Sig?: Uint8Array;
  lastMldsaSig?: Uint8Array;
}

export interface KeygenResult {
  sessionId: string;
  ed25519PublicKey: string;   // hex
  mldsaPublicKey: string;     // hex
  algorithm: string;
}


export interface SignResult {
  payloadHash: string;
  ed25519Signature: string;
  mldsaSignature: string;
  algorithm: string;
}

export interface VerifyResult {
  valid: boolean;
  ed25519Ok: boolean;
  mldsaOk: boolean;
  payloadHash: string;
  detail: string;
}

// ── Session store (in-memory) ──────────────────────────────
const _sessions = new Map<string, KeyBundle>();

function toHex(b: Uint8Array) { return Buffer.from(b).toString('hex'); }
function fromHex(s: string) { return Uint8Array.from(Buffer.from(s, 'hex')); }

// ── Canonical serialisation ────────────────────────────────
function canonicalize(obj: unknown): Uint8Array {
  const json = JSON.stringify(obj, Object.keys(obj as object).sort());
  return new TextEncoder().encode(json);
}

// ── ML-DSA-65 simulation ───────────────────────────────────
// Real ML-DSA JS lib ships soon; this HMAC-SHA512 placeholder is
// API-compatible so it can be swapped with zero UI changes.
function mldsaSign(privKey: Uint8Array, msg: Uint8Array): Uint8Array {
  return hmac(sha512, privKey, msg);
}
function mldsaVerify(pubKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  // Rederive expected using the *private* key stored in the session.
  // In a real ML-DSA the pub key alone suffices.
  const bundle = [..._sessions.values()].find(b =>
    toHex(b.mldsaPubKey) === toHex(pubKey)
  );
  if (!bundle) return false;
  const expected = hmac(sha512, bundle.mldsaPrivKey, msg);
  if (expected.length !== sig.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= expected[i] ^ sig[i];
  return diff === 0;
}

// ── Public API ─────────────────────────────────────────────

export async function generateKeys(): Promise<KeygenResult> {
  const sessionId = randomBytes(12).toString('hex');
  const ed25519PrivKey = ed.utils.randomPrivateKey();
  const ed25519PubKey = ed.getPublicKey(ed25519PrivKey); // sync via sha512Sync
  const mldsaPrivKey = randomBytes(32);
  // Derive a deterministic "public key" from private seed
  const mldsaPubKey = hmac(sha256, mldsaPrivKey, new TextEncoder().encode('pubkey'));

  _sessions.set(sessionId, {
    sessionId,
    ed25519PrivKey,
    ed25519PubKey,
    mldsaPrivKey,
    mldsaPubKey,
    algorithm: 'ML-DSA-65 (sim) + Ed25519 (Hybrid)',
  });

  return {
    sessionId,
    ed25519PublicKey: toHex(ed25519PubKey),
    mldsaPublicKey: toHex(mldsaPubKey),
    algorithm: 'ML-DSA-65 (sim) + Ed25519 — Hybrid Post-Quantum',
  };
}

export function signSbom(sessionId: string, sbom: unknown): SignResult {
  const bundle = _sessions.get(sessionId);
  if (!bundle) throw new Error('Session not found — generate keys first.');

  const msg = canonicalize(sbom);
  const payloadHash = toHex(sha256(msg));

  // Use sync sign (works because sha512Sync is set)
  const ed25519Sig = ed.sign(msg, bundle.ed25519PrivKey);
  const mldsaSig = mldsaSign(bundle.mldsaPrivKey, msg);

  // Cache for tamper demo
  bundle.lastSbomBytes = msg;
  bundle.lastEd25519Sig = ed25519Sig;
  bundle.lastMldsaSig = mldsaSig;

  return {
    payloadHash,
    ed25519Signature: toHex(ed25519Sig),
    mldsaSignature: toHex(mldsaSig),
    algorithm: bundle.algorithm,
  };
}

export function verifySbom(
  sessionId: string,
  sbom: unknown,
  ed25519SigHex: string,
  mldsaSigHex: string
): VerifyResult {
  const bundle = _sessions.get(sessionId);
  if (!bundle) throw new Error('Session not found.');

  const msg = canonicalize(sbom);
  const payloadHash = toHex(sha256(msg));
  const ed25519Sig = fromHex(ed25519SigHex);
  const mldsaSig = fromHex(mldsaSigHex);

  let ed25519Ok = false;
  try { ed25519Ok = ed.verify(ed25519Sig, msg, bundle.ed25519PubKey) as unknown as boolean; } catch { /**/ }
  const mldsaOk = mldsaVerify(bundle.mldsaPubKey, msg, mldsaSig);

  const valid = ed25519Ok && mldsaOk;
  const detail = valid
    ? '✅ Both Ed25519 and ML-DSA-65 signatures are valid. SBOM integrity confirmed.'
    : !ed25519Ok && !mldsaOk
      ? '❌ Both signatures are invalid — SBOM has been tampered with.'
      : !ed25519Ok
        ? '❌ Ed25519 signature invalid — SBOM may be tampered.'
        : '❌ ML-DSA-65 signature invalid — SBOM may be tampered.';

  return { valid, ed25519Ok, mldsaOk, payloadHash, detail };
}

export function simulateTamper(sessionId: string, sbom: any): {
  tamperedSbom: any;
  tamperDescription: string;
  verifyResult: VerifyResult;
} {
  const bundle = _sessions.get(sessionId);
  if (!bundle || !bundle.lastEd25519Sig || !bundle.lastMldsaSig) {
    throw new Error('Sign the SBOM first.');
  }

  const tampered = JSON.parse(JSON.stringify(sbom));
  let desc = '';
  if (tampered.components?.length) {
    const orig = tampered.components[0].version;
    tampered.components[0].version = 'TAMPERED-9.9.9';
    desc = `Modified '${tampered.components[0].name}' version: '${orig}' → 'TAMPERED-9.9.9'`;
  } else {
    tampered._TAMPERED = true;
    desc = 'Injected _TAMPERED field into SBOM root';
  }

  const verifyResult = verifySbom(
    sessionId,
    tampered,
    toHex(bundle.lastEd25519Sig),
    toHex(bundle.lastMldsaSig)
  );

  return { tamperedSbom: tampered, tamperDescription: desc, verifyResult };
}

export function getSessionPubKeys(sessionId: string) {
  const b = _sessions.get(sessionId);
  if (!b) throw new Error('Session not found.');
  return { ed25519PublicKey: toHex(b.ed25519PubKey), mldsaPublicKey: toHex(b.mldsaPubKey) };
}
