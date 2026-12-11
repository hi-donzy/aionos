// Sovereign Edge Ring cryptography module (RFC 8032 Ed25519 + SHA-256/SHA-512).
// Private seed stays strictly in the browser's localStorage and NEVER leaves the device.
// Works over BOTH HTTPS/localhost AND plain HTTP Tailscale/LAN on mobile phones (zero dependencies).

                               
                  
                       
                         
 

                             
                          
               
                          
                           
                      
                  
                         
                          
                         
 

                             
                   
               
                      
                       
                          
                    
                       
                        
                      
 

                           
                  
               
                          
                         
                         
                         
                        
                    
 

const STORAGE_KEY = "aios_browser_ring_seed_v2";

// --- Byte/Hex Helpers ---
export function bytesToHex(b            )         {
  let out = "";
  for (let i = 0; i < b.length; i++) {
    out += b[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex        )             {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function concatBytes(...arrs              )             {
  let total = 0;
  for (const a of arrs) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

// --- Pure-TS SHA-256 (FIPS 180-4) ---
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256(msg            )             {
  const bitLen = msg.length * 8;
  const padLen = ((msg.length + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x        , n        ) => (x >>> n) | (x << (32 - n));

  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, hs[i], false);
  return out;
}

// --- Pure-TS SHA-512 using BigInt (FIPS 180-4) ---
const MASK64 = 0xffffffffffffffffn;
const K512           = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];

function rotr64(x        , n        )         {
  return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
}

function sha512(msg            )             {
  const padLen = ((msg.length + 17 + 127) >> 7) << 7;
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const view = new DataView(buf.buffer);
  const bitLen = BigInt(msg.length) * 8n;
  view.setBigUint64(padLen - 16, bitLen >> 64n, false);
  view.setBigUint64(padLen - 8, bitLen & MASK64, false);

  let h0 = 0x6a09e667f3bcc908n, h1 = 0xbb67ae8584caa73bn;
  let h2 = 0x3c6ef372fe94f82bn, h3 = 0xa54ff53a5f1d36f1n;
  let h4 = 0x510e527fade682d1n, h5 = 0x9b05688c2b3e6c1fn;
  let h6 = 0x1f83d9abfb41bd6bn, h7 = 0x5be0cd19137e2179n;
  const w = new Array        (80);

  for (let off = 0; off < padLen; off += 128) {
    for (let i = 0; i < 16; i++) w[i] = view.getBigUint64(off + i * 8, false);
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const t1 = (h + S1 + ch + K512[i] + w[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) & MASK64;
      h = g; g = f; f = e; e = (d + t1) & MASK64;
      d = c; c = b; b = a; a = (t1 + t2) & MASK64;
    }
    h0 = (h0 + a) & MASK64; h1 = (h1 + b) & MASK64; h2 = (h2 + c) & MASK64; h3 = (h3 + d) & MASK64;
    h4 = (h4 + e) & MASK64; h5 = (h5 + f) & MASK64; h6 = (h6 + g) & MASK64; h7 = (h7 + h) & MASK64;
  }
  const out = new Uint8Array(64);
  const ov = new DataView(out.buffer);
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) ov.setBigUint64(i * 8, hs[i], false);
  return out;
}

// --- Pure-TS RFC 8032 Ed25519 (Edwards25519 Extended Coordinates) ---
const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const D2 = (2n * D) % P;
const BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;

                                                  // [X, Y, Z, T]
const ZERO_PT           = [0n, 1n, 1n, 0n];
const BASE_PT           = [BX, BY, 1n, (BX * BY) % P];

function modP(a        )         {
  const r = a % P;
  return r >= 0n ? r : r + P;
}

function powMod(base        , exp        , mod        )         {
  let res = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return res;
}

function ptAdd(p1          , p2          )           {
  const [X1, Y1, Z1, T1] = p1;
  const [X2, Y2, Z2, T2] = p2;
  const A = modP((Y1 - X1) * (Y2 - X2));
  const B = modP((Y1 + X1) * (Y2 + X2));
  const C = modP(T1 * D2 * T2);
  const DD = modP(Z1 * 2n * Z2);
  const E = modP(B - A);
  const F = modP(DD - C);
  const G = modP(DD + C);
  const H = modP(B + A);
  return [modP(E * F), modP(G * H), modP(F * G), modP(E * H)];
}

function scalarMul(k        , pt          )           {
  let res           = ZERO_PT;
  let addend           = pt;
  let n = k;
  while (n > 0n) {
    if ((n & 1n) === 1n) res = ptAdd(res, addend);
    addend = ptAdd(addend, addend);
    n >>= 1n;
  }
  return res;
}

function bytesToLE(b            )         {
  let out = 0n;
  for (let i = b.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(b[i]);
  }
  return out;
}

function leToBytes32(n        )             {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function encodePoint(pt          )             {
  const [X, Y, Z] = pt;
  const zInv = powMod(Z, P - 2n, P);
  const x = modP(X * zInv);
  const y = modP(Y * zInv);
  const out = leToBytes32(y);
  if ((x & 1n) === 1n) out[31] |= 0x80;
  return out;
}

export function ed25519PublicKey(seed            )             {
  const h = sha512(seed);
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  const a = bytesToLE(h.subarray(0, 32));
  return encodePoint(scalarMul(a, BASE_PT));
}

export function ed25519Sign(seed            , msg            )             {
  const h = sha512(seed);
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  const a = bytesToLE(h.subarray(0, 32));
  const prefix = h.subarray(32, 64);
  const pub = encodePoint(scalarMul(a, BASE_PT));

  const r = bytesToLE(sha512(concatBytes(prefix, msg))) % L;
  const R = encodePoint(scalarMul(r, BASE_PT));
  const k = bytesToLE(sha512(concatBytes(R, pub, msg))) % L;
  const S = (r + k * a) % L;
  return concatBytes(R, leToBytes32(S));
}

// --- High-level Browser Edge Ring Manager ---
export function getOrCreateBrowserRing(label = "browser-edge-ring0")                                               {
  let seedHex = typeof window !== "undefined" ? window.localStorage.getItem(STORAGE_KEY) : null;
  let seed            ;
  if (seedHex && seedHex.length === 64) {
    seed = hexToBytes(seedHex);
  } else {
    seed = new Uint8Array(32);
    crypto.getRandomValues(seed);
    seedHex = bytesToHex(seed);
    if (typeof window !== "undefined") {
      window.localStorage.setItem(STORAGE_KEY, seedHex);
    }
  }
  const pub = ed25519PublicKey(seed);
  const ringID = "ring-" + bytesToHex(sha256(pub)).slice(0, 12);
  return {
    seed,
    identity: {
      ring_id: ringID,
      device_label: label,
      public_key_hex: bytesToHex(pub),
    },
  };
}

const DEFAULT_POLICY_VERSION = "policy-v2.1";

export function canonicalRenderedView(b            )         {
  const policyVer = b.policy_version || DEFAULT_POLICY_VERSION;
  const files = b.files_changed || [];
  const drafts = b.draft_previews || [];
  let out = `policy=${policyVer}\nbase=${b.base}\ntaint=${b.taint_level}\nrule=${b.rule_id || ""}\nresidual=${b.residual_count}\n`;
  out += `files=${files.length}\n`;
  for (const f of files) {
    out += `f:${f}\n`;
  }
  out += `outbox=${drafts.length}\n`;
  for (const d of drafts) {
    out += `d:${d}\n`;
  }
  return out;
}

export function computeDisplayDigest(b            )         {
  return bytesToHex(sha256(new TextEncoder().encode(canonicalRenderedView(b))));
}

export function signRingSeal(seed            , identity              , proof            )           {
  const policyVer = proof.brief.policy_version || DEFAULT_POLICY_VERSION;
  const displayDigest = computeDisplayDigest(proof.brief);
  const payload = `aios-ring-seal-v2.1|${identity.ring_id}|${proof.base}|${proof.proposal_digest}|${policyVer}|${displayDigest}|${proof.brief.summary_digest}`;
  const sig = ed25519Sign(seed, new TextEncoder().encode(payload));
  return {
    ring_id: identity.ring_id,
    base: proof.base,
    proposal_digest: proof.proposal_digest,
    policy_version: policyVer,
    display_digest: displayDigest,
    summary_digest: proof.brief.summary_digest,
    signature_hex: bytesToHex(sig),
    sealed_at: new Date().toISOString(),
  };
}

// --- Theorem B: Fresh Human Presence Gate (WebAuthn Platform Biometric + Plain-HTTP Confirm Fallback) ---
const WEBAUTHN_CRED_KEY = "aionos_ring_webauthn_cred_v1";

export async function requireUserPresence(identity              , proof            )                                  {
  const challenge = sha256(new TextEncoder().encode(canonicalRenderedView(proof.brief)));
  const hasWebAuthn =
    typeof window !== "undefined" &&
    window.isSecureContext &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    !!navigator.credentials;

  if (hasWebAuthn) {
    try {
      let credHex = window.localStorage.getItem(WEBAUTHN_CRED_KEY);
      if (!credHex) {
        const created = (await navigator.credentials.create({
          publicKey: {
            challenge: challenge.buffer               ,
            rp: { name: "AionOS Sovereign Ring" },
            user: {
              id: new TextEncoder().encode(identity.ring_id),
              name: identity.ring_id,
              displayName: identity.device_label,
            },
            pubKeyCredParams: [
              { type: "public-key", alg: -7 },
              { type: "public-key", alg: -257 },
            ],
            authenticatorSelection: {
              authenticatorAttachment: "platform",
              userVerification: "required",
            },
            timeout: 30000,
          },
        }))                              ;
        if (!created) throw new Error("WebAuthn registration cancelled");
        credHex = bytesToHex(new Uint8Array(created.rawId));
        window.localStorage.setItem(WEBAUTHN_CRED_KEY, credHex);
        return "webauthn";
      }
      const credId = hexToBytes(credHex);
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: challenge.buffer               ,
          allowCredentials: [{ type: "public-key", id: credId.buffer                }],
          userVerification: "required",
          timeout: 30000,
        },
      });
      if (!assertion) throw new Error("Biometric presence assertion cancelled");
      return "webauthn";
    } catch (err) {
      // If user explicitly cancelled biometric prompt, abort signing (fail closed).
      if ((err         ).name === "NotAllowedError") {
        throw new Error("Signing aborted: biometric user presence cancelled");
      }
      // Fall through to explicit confirm dialog if platform authenticator is unavailable on this device.
    }
  }

  if (typeof window !== "undefined" && typeof window.confirm === "function") {
    const outboxSummary =
      proof.brief.draft_previews && proof.brief.draft_previews.length > 0
        ? proof.brief.draft_previews.join("\n  - ")
        : "0 (no external side effects)";
    const ok = window.confirm(
      `[AionOS Ring Seal · Confirm Human Presence]\n` +
        `Policy: ${proof.brief.policy_version || DEFAULT_POLICY_VERSION}\n` +
        `Base: ${proof.brief.base}\n` +
        `Files: ${(proof.brief.files_changed || []).join(", ") || "none"}\n` +
        `Taint: ${proof.brief.taint_level}\n` +
        `Outbox:\n  - ${outboxSummary}\n\n` +
        `Sign Seal locally with ${identity.ring_id}?`
    );
    if (!ok) {
      throw new Error("Signing aborted by human operator");
    }
  }
  return "confirm";
}

export function buildPairingURI(identity              , origin        )         {
  const params = new URLSearchParams({
    ring_id: identity.ring_id,
    pub: identity.public_key_hex,
    label: identity.device_label,
    origin,
  });
  return `aionos-ring://pair?${params.toString()}`;
}
