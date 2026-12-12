// Edge Ring signing module using W3C WebCrypto (Ed25519 + SHA-256).
// Private keys are created with extractable=false and persisted in IndexedDB.

                               
                  
                       
                         
 

                                    
                        
                       
                         
 

                             
                          
                    
               
                          
                           
                      
                  
                         
                          
                         
 

                             
                   
                    
               
                      
                       
                          
                    
                       
                        
                      
 

                           
                  
                   
               
                          
                        
                         
                         
                         
                      
                     
                        
                    
 

const IDB_NAME = "aionos_ring_keystore_v1";
const IDB_STORE = "keys";
const IDB_KEY_ID = "primary_ed25519_keypair";
const DEFAULT_POLICY_VERSION = "policy-v3.1";
const WEBAUTHN_CRED_KEY = "aionos_ring_webauthn_cred_v1";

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

function getSubtle()               {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "WebCrypto subtle API unavailable (requires Secure Context: HTTPS via `boled --tls-auto` or localhost)"
    );
  }
  return subtle;
}

// --- Native W3C WebCrypto SHA-256 ---
export async function sha256(msg            )                      {
  const digest = await getSubtle().digest("SHA-256", msg                );
  return new Uint8Array(digest);
}

async function buildRingHandle(keyPair               , label        )                             {
  const subtle = getSubtle();
  const rawPub = new Uint8Array(await subtle.exportKey("raw", keyPair.publicKey));
  const pubDigest = await sha256(rawPub);
  const ringID = "ring-" + bytesToHex(pubDigest).slice(0, 12);
  return {
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
    identity: {
      ring_id: ringID,
      device_label: label,
      public_key_hex: bytesToHex(rawPub),
    },
  };
}

// --- Ephemeral Non-Extractable WebCrypto Ring (Node.js E2E / headless runtimes) ---
export async function generateEphemeralWebCryptoRing(
  label = "ephemeral-webcrypto-ring0"
)                             {
  const subtle = getSubtle();
  const keyPair = (await subtle.generateKey(
    { name: "Ed25519" },
    false,
    ["sign", "verify"]
  ))                 ;
  return buildRingHandle(keyPair, label);
}

// --- IndexedDB Non-Extractable CryptoKeyPair Persistence ---
                           
                        
                       
                    
 

function openKeyStore()                       {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
  });
}

function idbGetKeyPair(db             )                                       {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, "readonly");
    const req = tx.objectStore(IDB_STORE).get(IDB_KEY_ID);
    req.onsuccess = () => resolve(req.result                               );
    req.onerror = () => reject(req.error ?? new Error("IndexedDB read failed"));
  });
}

function idbPutKeyPair(db             , rec                 )                {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, "readwrite");
    tx.objectStore(IDB_STORE).put(rec, IDB_KEY_ID);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("IndexedDB write failed"));
  });
}

// --- High-level Browser Edge Ring Manager (extractable=false in IndexedDB) ---
export async function getOrCreateBrowserRing(
  label = "browser-edge-ring0"
)                             {
  if (typeof indexedDB === "undefined") {
    return generateEphemeralWebCryptoRing(label);
  }
  const db = await openKeyStore();
  try {
    const existing = await idbGetKeyPair(db);
    if (existing && existing.privateKey && existing.publicKey) {
      return await buildRingHandle(
        { privateKey: existing.privateKey, publicKey: existing.publicKey },
        label
      );
    }
    const subtle = getSubtle();
    const keyPair = (await subtle.generateKey(
      { name: "Ed25519" },
      false,
      ["sign", "verify"]
    ))                 ;
    await idbPutKeyPair(db, {
      privateKey: keyPair.privateKey,
      publicKey: keyPair.publicKey,
      createdAt: new Date().toISOString(),
    });
    return await buildRingHandle(keyPair, label);
  } finally {
    db.close();
  }
}

export function canonicalRenderedView(b            )         {
  const policyVer = b.policy_version || DEFAULT_POLICY_VERSION;
  const rev = b.revision || "r0";
  const files = b.files_changed || [];
  const drafts = b.draft_previews || [];
  let out = `policy=${policyVer}\nrevision=${rev}\nbase=${b.base}\ntaint=${b.taint_level}\nrule=${b.rule_id || ""}\nresidual=${b.residual_count}\n`;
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

export async function computeDisplayDigest(b            )                  {
  return bytesToHex(await sha256(new TextEncoder().encode(canonicalRenderedView(b))));
}

export async function signRingSeal(
  privateKey           ,
  identity              ,
  proof            ,
  approvalID = "",
  ttlSec = 300
)                    {
  const rev = proof.revision || proof.brief.revision || "r0";
  const briefWithRev             = { ...proof.brief, revision: rev };
  const policyVer = briefWithRev.policy_version || DEFAULT_POLICY_VERSION;
  const displayDigest = await computeDisplayDigest(briefWithRev);
  let apv = approvalID;
  if (!apv) {
    const rnd = new Uint8Array(8);
    globalThis.crypto.getRandomValues(rnd);
    apv = "apv-" + bytesToHex(rnd);
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const expiresSec = nowSec + ttlSec;
  const payload = `aios-ring-seal-v3|${identity.ring_id}|${rev}|${proof.base}|${proof.proposal_digest}|${proof.signature_hex}|${policyVer}|${displayDigest}|${apv}|${expiresSec}`;
  const payloadBytes = new TextEncoder().encode(payload);
  const sigBuf = await getSubtle().sign({ name: "Ed25519" }, privateKey, payloadBytes);
  const sig = new Uint8Array(sigBuf);
  return {
    ring_id: identity.ring_id,
    revision: rev,
    base: proof.base,
    proposal_digest: proof.proposal_digest,
    proof_sig_hex: proof.signature_hex,
    policy_version: policyVer,
    display_digest: displayDigest,
    summary_digest: proof.brief.summary_digest,
    approval_id: apv,
    expires_at: new Date(expiresSec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    signature_hex: bytesToHex(sig),
    sealed_at: new Date(nowSec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
  };
}

// --- Theorem B: Fresh Human Presence Gate (WebAuthn Platform Biometric + Confirm Fallback) ---
export async function requireUserPresence(
  identity              ,
  proof            
)                                  {
  const challenge = await sha256(new TextEncoder().encode(canonicalRenderedView(proof.brief)));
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
      if ((err         ).name === "NotAllowedError") {
        throw new Error("Signing aborted: biometric user presence cancelled");
      }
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
