import {
  canApplyContract,
                       
                
                   
                 
                  
                      
} from "./contract.js";
import {
  buildPairingURI,
  getOrCreateBrowserRing,
  requireUserPresence,
  signRingSeal,
                         
                  
} from "./ring_crypto.js";

const API_BASE = "";
const TOKEN_KEY = "agentvm_api_token";

function getToken()         {
  return window.localStorage.getItem(TOKEN_KEY) ?? "";
}

let sandboxes                = [];
let selectedID                = null;
const verifyCache = new Map                        ();
const diffCache = new Map                    ();
const cmdLogs = new Map                  ();
let lastTaskResult                    = null;
let liveEvents              = [];
let activeES                     = null;
                      
                    
                 
                      
                 
                  
                     
                    
 

let pendingApprovals                    = [];
let browserRingPromise                                    = null;
let v2Survivors               = [];

function ensureBrowserRing()                             {
  if (!browserRingPromise) {
    browserRingPromise = getOrCreateBrowserRing("mobile-web-ring0").catch((err) => {
      browserRingPromise = null;
      throw err;
    });
  }
  return browserRingPromise;
}

async function api   (method        , path        , body          )             {
  const headers                         = { "Content-Type": "application/json" };
  const tok = getToken();
  if (tok) {
    headers["Authorization"] = `Bearer ${tok}`;
  }
  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) {
    throw new Error(data?.error ?? `HTTP ${res.status}`);
  }
  return data     ;
}

function setStatus(msg        , isError = false)       {
  const el = document.getElementById("status-bar");
  if (!el) return;
  el.textContent = msg;
  el.className = isError ? "status error" : "status ok";
}

function escapeHTML(s        )         {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function shortHash(s        )         {
  return s.length > 12 ? s.slice(0, 12) : s;
}

function renderColoredDiff(raw        )         {
  if (!raw.trim()) return `<div class="muted">(binary or empty diff)</div>`;
  const lines = raw.split("\n").map((line) => {
    const safe = escapeHTML(line);
    if (line.startsWith("+") && !line.startsWith("+++")) {
      return `<div class="diff-line diff-add">${safe}</div>`;
    }
    if (line.startsWith("-") && !line.startsWith("---")) {
      return `<div class="diff-line diff-del">${safe}</div>`;
    }
    if (line.startsWith("@@")) {
      return `<div class="diff-line diff-hunk">${safe}</div>`;
    }
    return `<div class="diff-line">${safe}</div>`;
  });
  return `<div class="diff-box">${lines.join("")}</div>`;
}

async function refreshList()                {
  try {
    sandboxes = (await api               ("GET", "/sandboxes")) ?? [];
    if (selectedID && !sandboxes.some((s) => s.sandboxID === selectedID)) {
      selectedID = sandboxes[0]?.sandboxID ?? null;
    } else if (!selectedID && sandboxes.length > 0) {
      selectedID = sandboxes[0].sandboxID;
    }
    renderTree();
    renderTaskHistory();
    renderDetail();
  } catch (err) {
    setStatus(`Failed to load sandboxes: ${(err         ).message}`, true);
  }
}

function renderApprovals()       {
  const el = document.getElementById("approval-banner");
  if (!el) return;
  if (pendingApprovals.length === 0) {
    el.innerHTML = "";
    return;
  }
  const items = pendingApprovals
    .map(
      (a) => `
      <div class="approval-item">
        <div>
          <span class="pill fail">EGRESS PAUSED</span>
          <strong>${escapeHTML(a.method)} ${escapeHTML(a.targetHost + a.targetPath)}</strong>
          <span class="muted">(${escapeHTML(a.sessionID)} · ${escapeHTML(a.reason)})</span>
        </div>
        <div class="node-actions">
          <button class="btn-sm primary" data-approve-id="${escapeHTML(a.id)}" data-allow="1">Allow Once</button>
          <button class="btn-sm danger" data-approve-id="${escapeHTML(a.id)}" data-allow="0">Deny</button>
        </div>
      </div>`
    )
    .join("");
  el.innerHTML = items;

  el.querySelectorAll                   ("button[data-approve-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.approveId ;
      const allow = btn.dataset.allow === "1";
      try {
        await api("POST", `/approvals/${id}/decide`, { allow });
        setStatus(allow ? `Approved egress ${id} once` : `Denied egress ${id}`);
        await pollApprovals();
      } catch (err) {
        setStatus(`Approval decision failed: ${(err         ).message}`, true);
      }
    });
  });
}

async function pollApprovals()                {
  try {
    pendingApprovals = (await api                   ("GET", "/approvals")) ?? [];
    renderApprovals();
  } catch {
    // ignore transient poll errors
  }
}

function renderTaskHistory()       {
  const el = document.getElementById("task-history");
  if (!el) return;
  if (!lastTaskResult && liveEvents.length === 0) {
    el.innerHTML = "";
    return;
  }
  const evHTML = liveEvents.length
    ? `<div class="muted" style="font-size:11px;margin:6px 0;">${liveEvents
        .map((e) => `• [${escapeHTML(e.kind)}] ${escapeHTML(e.message)}`)
        .join("<br/>")}</div>`
    : "";
  const rows = (lastTaskResult?.attempts ?? [])
    .map(
      (a) => `
      <div class="attempt-card">
        <div class="node-head">
          <span><strong>Attempt #${a.attempt}</strong> · <code>${escapeHTML(a.sandboxID)}</code></span>
          <span class="pill ${a.passed ? "pass" : "fail"}">${a.passed ? "PASS" : "REWOUND"}</span>
        </div>
        ${a.failureNote ? `<div class="err-txt" style="margin-top:4px;font-size:11px;">${escapeHTML(a.failureNote)}</div>` : ""}
        <pre style="margin-top:6px;max-height:110px;">${escapeHTML(a.agentOutput.trim() || "(no output)")}</pre>
      </div>`
    )
    .join("");
  const label = lastTaskResult ? `${lastTaskResult.taskID} · ${lastTaskResult.status}` : "running";
  el.innerHTML = `<div style="margin-top:10px;"><h4>Autonomous Task Trajectory (${escapeHTML(label)})</h4>${evHTML}${rows}</div>`;
}

function renderTree()       {
  const container = document.getElementById("fork-tree");
  if (!container) return;

  if (sandboxes.length === 0) {
    container.innerHTML = `<div class="empty">No active MicroVMs. Launch one or dispatch an AI task.</div>`;
    return;
  }

  const byParent = new Map                       ();
  const known = new Set(sandboxes.map((s) => s.sandboxID));
  for (const s of sandboxes) {
    const key = s.parentID && known.has(s.parentID) ? s.parentID : "__root__";
    const list = byParent.get(key) ?? [];
    list.push(s);
    byParent.set(key, list);
  }

  const rows           = [];
  const walk = (parentKey        , depth        )       => {
    for (const s of byParent.get(parentKey) ?? []) {
      const isSelected = s.sandboxID === selectedID;
      const v = verifyCache.get(s.sandboxID);
      let badge = `<span class="pill idle">EXPLORING</span>`;
      if (s.state === "paused") {
        badge = `<span class="pill idle">PAUSED (0 RAM)</span>`;
      } else if (v) {
        badge = canApplyContract(v.contract)
          ? `<span class="pill pass">READY</span>`
          : `<span class="pill fail">BLOCKED</span>`;
      }
      const pauseBtn =
        s.state === "paused"
          ? `<button class="btn-sm" data-action="resume" data-id="${escapeHTML(s.sandboxID)}">Resume</button>`
          : `<button class="btn-sm" data-action="pause" data-id="${escapeHTML(s.sandboxID)}">Pause</button>`;
      const prefix = depth > 0 ? `<span class="branch-line">${"│ ".repeat(depth - 1)}├─</span>` : "";
      rows.push(`
        <div class="node ${isSelected ? "selected" : ""}" data-id="${escapeHTML(s.sandboxID)}">
          <div class="node-head">
            <span>${prefix}<strong>${escapeHTML(s.sandboxID)}</strong></span>
            ${badge}
          </div>
          <div class="node-meta">
            CID=${s.vsockCID} · ${s.bootMs}ms · ${escapeHTML(s.templateID)}
          </div>
          <div class="node-actions">
            ${pauseBtn}
            <button class="btn-sm" data-action="fork" data-id="${escapeHTML(s.sandboxID)}">Fork</button>
            <button class="btn-sm danger" data-action="delete" data-id="${escapeHTML(s.sandboxID)}">Delete</button>
          </div>
        </div>
      `);
      walk(s.sandboxID, depth + 1);
    }
  };
  walk("__root__", 0);
  container.innerHTML = rows.join("");

  container.querySelectorAll             (".node").forEach((el) => {
    el.addEventListener("click", (ev) => {
      const target = ev.target               ;
      if (target.closest("button")) return;
      selectedID = el.dataset.id ?? null;
      renderTree();
      renderDetail();
    });
  });

  container.querySelectorAll                   ("button[data-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.id ;
      if (btn.dataset.action === "pause") {
        setStatus(`Snapshotting RAM & hibernating ${id}...`);
        try {
          await api             ("POST", `/sandboxes/${id}/pause`);
          setStatus(`Paused ${id} to disk (0 CPU / 0 RAM)`);
          await refreshList();
        } catch (err) {
          setStatus(`Pause failed: ${(err         ).message}`, true);
        }
      } else if (btn.dataset.action === "resume") {
        setStatus(`Restoring ${id} from memory snapshot...`);
        try {
          const resumed = await api             ("POST", `/sandboxes/${id}/resume`);
          setStatus(`Resumed ${id} in ${resumed.bootMs}ms`);
          await refreshList();
        } catch (err) {
          setStatus(`Resume failed: ${(err         ).message}`, true);
        }
      } else if (btn.dataset.action === "fork") {
        setStatus(`Forking ${id} into parallel MicroVM...`);
        try {
          const child = await api             ("POST", `/sandboxes/${id}/fork`);
          selectedID = child.sandboxID;
          setStatus(`Forked ${child.sandboxID} (CID=${child.vsockCID}) in ${child.bootMs}ms`);
          await refreshList();
        } catch (err) {
          setStatus(`Fork failed: ${(err         ).message}`, true);
        }
      } else if (btn.dataset.action === "delete") {
        setStatus(`Rewinding & deleting ${id}...`);
        try {
          await api("DELETE", `/sandboxes/${id}`);
          verifyCache.delete(id);
          diffCache.delete(id);
          cmdLogs.delete(id);
          setStatus(`Deleted ${id} (CoW changes discarded)`);
          await refreshList();
        } catch (err) {
          setStatus(`Delete failed: ${(err         ).message}`, true);
        }
      }
    });
  });
}

function renderDetail()       {
  const header = document.getElementById("selected-header");
  const outEl = document.getElementById("cmd-output");
  const contractEl = document.getElementById("contract-panel");
  if (!header || !outEl || !contractEl) return;

  const s = sandboxes.find((x) => x.sandboxID === selectedID);
  if (!s) {
    header.textContent = "No sandbox selected";
    outEl.textContent = "";
    contractEl.innerHTML = `<div class="empty">Select or launch a MicroVM (or dispatch an AI task above) to inspect its 5-Second State Contract.</div>`;
    return;
  }

  header.innerHTML = `
    <strong>${escapeHTML(s.sandboxID)}</strong>
    <span class="muted">Repo: ${escapeHTML(s.repoDir)} · CID ${s.vsockCID} · Boot ${s.bootMs}ms</span>
  `;
  outEl.textContent = (cmdLogs.get(s.sandboxID) ?? ["(no manual commands run yet)"]).join("\n");

  const v = verifyCache.get(s.sandboxID);
  if (!v) {
    contractEl.innerHTML = `<div class="empty">Run <strong>Verify Clean-Room</strong> to project changes and generate the 5-Second State Contract.</div>`;
    return;
  }

  const c = v.contract;
  const d = v.delta;
  const ready = canApplyContract(c);
  const diffs = diffCache.get(s.sandboxID) ?? [];
  const diffByPath = new Map(diffs.map((fd) => [fd.path, fd.diff]));

  const checksHTML = (c.checks ?? [])
    .map(
      (chk) => `
      <div class="check-row">
        <span class="pill ${chk.passed ? "pass" : "fail"}">${chk.passed ? "PASS" : "FAIL"}</span>
        <span><strong>${escapeHTML(chk.name)}</strong> — ${escapeHTML(chk.summary)}</span>
      </div>`
    )
    .join("");

  const filesHTML = (d.files ?? []).length
    ? (d.files ?? [])
        .map((f) => {
          const unified = diffByPath.get(f.path);
          return `
        <details class="file-diff-item" ${unified ? "open" : ""}>
          <summary class="file-row">
            <span class="op op-${escapeHTML(f.operation)}">${escapeHTML(f.operation.toUpperCase())}</span>
            <code>${escapeHTML(f.path)}</code>
          </summary>
          ${unified !== undefined ? renderColoredDiff(unified) : `<div class="muted" style="padding:6px;">Click "Load Diff" to inspect line changes.</div>`}
        </details>`;
        })
        .join("")
    : `<div class="muted">No net file mutations.</div>`;

  const outboxHTML = (d.staged_actions ?? []).length
    ? (d.staged_actions ?? [])
        .map(
          (a) => `
        <div class="file-row">
          <span class="op op-modify">${escapeHTML(a.method)}</span>
          <code>${escapeHTML(a.target_host + a.target_path)}</code>
        </div>`
        )
        .join("")
    : `<div class="muted">0 staged external writes.</div>`;

  contractEl.innerHTML = `
    <div class="contract-card">
      <div class="contract-meta">
        <span>Base Root: <code>${escapeHTML(c.base_root)}</code></span>
        <span>Delta: <code>${escapeHTML(shortHash(c.delta_digest))}</code></span>
        <span>Residual: <strong class="${c.residual_count === 0 ? "ok-txt" : "err-txt"}">${c.residual_count}</strong></span>
      </div>
      <h4>Deterministic Clean-Room Checks</h4>
      ${checksHTML}
      <div class="node-head">
        <h4>Net Workspace Mutations (${c.files_mutated})</h4>
        <button id="btn-load-diff" class="btn-sm">Refresh Diff</button>
      </div>
      ${filesHTML}
      <h4>Staged Outbox Actions (${c.staged_outbox})</h4>
      ${outboxHTML}
      <div class="contract-actions">
        <button id="btn-apply" class="btn primary" ${ready ? "" : "disabled"}>
          [A]pply to Host Repo
        </button>
        <button id="btn-rewind" class="btn danger">
          [R]ewind &amp; Discard
        </button>
      </div>
    </div>
  `;

  document.getElementById("btn-load-diff")?.addEventListener("click", async () => {
    try {
      const list = (await api            ("GET", `/sandboxes/${s.sandboxID}/diff`)) ?? [];
      diffCache.set(s.sandboxID, list);
      renderDetail();
    } catch (err) {
      setStatus(`Load diff failed: ${(err         ).message}`, true);
    }
  });

  document.getElementById("btn-apply")?.addEventListener("click", async () => {
    setStatus(`Applying verified delta ${shortHash(c.delta_digest)} to host repo...`);
    try {
      const res = await api                                     ("POST", `/sandboxes/${s.sandboxID}/apply`, {
        approver: "web-operator",
        deltaDigest: d.digest,
        contractDigest: c.contract_digest,
      });
      setStatus(`APPLIED cleanly! New host root: ${res.newRoot}`);
      await refreshList();
    } catch (err) {
      setStatus(`Apply blocked: ${(err         ).message}`, true);
    }
  });

  document.getElementById("btn-rewind")?.addEventListener("click", async () => {
    setStatus(`Rewinding ${s.sandboxID}...`);
    try {
      await api("DELETE", `/sandboxes/${s.sandboxID}`);
      verifyCache.delete(s.sandboxID);
      diffCache.delete(s.sandboxID);
      cmdLogs.delete(s.sandboxID);
      setStatus(`Rewound ${s.sandboxID} cleanly (host untouched)`);
      await refreshList();
    } catch (err) {
      setStatus(`Rewind failed: ${(err         ).message}`, true);
    }
  });
}

function wireEvents()       {
  const tokInput = document.getElementById("input-token")                           ;
  if (tokInput) {
    tokInput.value = getToken();
  }
  document.getElementById("btn-save-token")?.addEventListener("click", () => {
    if (!tokInput) return;
    window.localStorage.setItem(TOKEN_KEY, tokInput.value.trim());
    setStatus("API Token saved locally in browser.");
    void refreshList();
    void pollApprovals();
  });

  document.getElementById("btn-dispatch-task")?.addEventListener("click", async () => {
    const repoDir = (document.getElementById("task-repo")                    ).value.trim();
    const goal = (document.getElementById("task-goal")                       ).value.trim();
    const probeCmd = (document.getElementById("task-probe")                    ).value.trim();
    const model = (document.getElementById("task-model")                    ).value.trim() || "deepseek-chat";
    const apiBase =
      (document.getElementById("task-apibase")                    ).value.trim() ||
      "http://127.0.0.1:8080/https/api.deepseek.com";
    const maxAttempts = Number((document.getElementById("task-attempts")                    ).value || "3");

    if (!goal) {
      setStatus("Please enter a task goal for the AI agent.", true);
      return;
    }

    const btn = document.getElementById("btn-dispatch-task")                     ;
    btn.disabled = true;
    liveEvents = [];
    if (activeES) {
      activeES.close();
      activeES = null;
    }
    setStatus(`Dispatching async ${model} task inside isolated MicroVM...`);
    try {
      const started = await api            ("POST", "/tasks", {
        repoDir,
        goal,
        probeCmd,
        model,
        apiBase,
        apiKey: "PHANTOM_LLM_KEY",
        maxAttempts,
      });
      lastTaskResult = started;
      renderTaskHistory();

      const tok = getToken();
      const esURL = tok
        ? `/tasks/${started.taskID}/events?token=${encodeURIComponent(tok)}`
        : `/tasks/${started.taskID}/events`;
      const es = new EventSource(esURL);
      activeES = es;
      es.onmessage = async (msg) => {
        try {
          const ev = JSON.parse(msg.data)             ;
          liveEvents.push(ev);
          setStatus(`[${started.taskID}] ${ev.message}`);
          renderTaskHistory();

          if (ev.kind === "ready" || ev.kind === "failed") {
            es.close();
            activeES = null;
            btn.disabled = false;
            const finalRec = await api            ("GET", `/tasks/${started.taskID}`);
            lastTaskResult = finalRec;
            if (finalRec.sandbox && finalRec.verify) {
              selectedID = finalRec.sandbox.sandboxID;
              verifyCache.set(finalRec.sandbox.sandboxID, finalRec.verify);
              try {
                const diffs = (await api            ("GET", `/sandboxes/${finalRec.sandbox.sandboxID}/diff`)) ?? [];
                diffCache.set(finalRec.sandbox.sandboxID, diffs);
              } catch {
                // non-fatal
              }
              setStatus(`Task ${finalRec.taskID} READY TO APPLY! Inspect diff & approve below.`);
            } else {
              setStatus(`Task ${finalRec.taskID} finished with status: ${finalRec.status}`, true);
            }
            await refreshList();
          }
        } catch {
          // ignore malformed SSE event
        }
      };
      es.onerror = async () => {
        es.close();
        activeES = null;
        btn.disabled = false;
        try {
          lastTaskResult = await api            ("GET", `/tasks/${started.taskID}`);
          await refreshList();
        } catch {
          // ignore
        }
      };
    } catch (err) {
      btn.disabled = false;
      setStatus(`Task failed: ${(err         ).message}`, true);
    }
  });

  document.getElementById("btn-create")?.addEventListener("click", async () => {
    const repoInput = document.getElementById("input-repo")                    ;
    const repoDir = repoInput.value.trim();
    setStatus("Booting hardware MicroVM...");
    try {
      const s = await api             ("POST", "/sandboxes", {
        templateID: "dev-alpine",
        repoDir,
      });
      selectedID = s.sandboxID;
      setStatus(`MicroVM ${s.sandboxID} ready in ${s.bootMs}ms (CID=${s.vsockCID})`);
      await refreshList();
    } catch (err) {
      setStatus(`Create failed: ${(err         ).message}`, true);
    }
  });

  document.getElementById("btn-exec")?.addEventListener("click", async () => {
    if (!selectedID) return;
    const cmdInput = document.getElementById("input-cmd")                    ;
    const cmd = cmdInput.value.trim();
    if (!cmd) return;
    setStatus(`Executing inside ${selectedID}...`);
    try {
      const res = await api                                        (
        "POST",
        `/sandboxes/${selectedID}/commands`,
        { cmd }
      );
      verifyCache.delete(selectedID);
      diffCache.delete(selectedID);
      const history = cmdLogs.get(selectedID) ?? [];
      history.push(`$ ${cmd}  (${res.durationMs}ms)\n${res.stdout.trimEnd()}`);
      cmdLogs.set(selectedID, history);
      setStatus(`Command finished in ${res.durationMs}ms`);
      renderTree();
      renderDetail();
    } catch (err) {
      setStatus(`Exec failed: ${(err         ).message}`, true);
    }
  });

  document.getElementById("btn-verify")?.addEventListener("click", async () => {
    if (!selectedID) return;
    const probeInput = document.getElementById("input-probe")                    ;
    const probeCmd = probeInput.value.trim();
    setStatus(`Reconstructing clean environment & verifying ${selectedID}...`);
    try {
      const resp = await api                ("POST", `/sandboxes/${selectedID}/verify`, { probeCmd });
      verifyCache.set(selectedID, resp);
      const diffs = (await api            ("GET", `/sandboxes/${selectedID}/diff`)) ?? [];
      diffCache.set(selectedID, diffs);
      setStatus(
        canApplyContract(resp.contract)
          ? `Clean-room verified: READY TO APPLY (Residual=0)`
          : `Clean-room verification FAILED or Residual > 0 (Apply locked)`
      );
      renderTree();
      renderDetail();
    } catch (err) {
      setStatus(`Verify failed: ${(err         ).message}`, true);
    }
  });

  document.getElementById("btn-refresh")?.addEventListener("click", () => {
    void refreshList();
  });

  // --- v2 Sovereign Ring (Non-Extractable WebCrypto Ed25519 Key in IndexedDB) ---
  const ringBadge = document.getElementById("ring-badge");
  void ensureBrowserRing()
    .then((ring) => {
      if (ringBadge) {
        ringBadge.textContent = `Ring: ${ring.identity.ring_id} (WebCrypto local)`;
        ringBadge.className = "pill pass";
      }
    })
    .catch((err) => {
      if (ringBadge) {
        ringBadge.textContent = "Ring: HTTPS required (--tls-auto)";
        ringBadge.className = "pill fail";
      }
      setStatus((err         ).message, true);
    });

  document.getElementById("btn-ring-enroll")?.addEventListener("click", async () => {
    try {
      const ring = await ensureBrowserRing();
      await api("POST", "/v2/rings", ring.identity);
      const uri = buildPairingURI(ring.identity, window.location.origin);
      const outEl = document.getElementById("v2-ring-output");
      if (outEl && v2Survivors.length === 0) {
        outEl.innerHTML = `<span class="pill pass">PAIRED</span> <code>${escapeHTML(ring.identity.ring_id)}</code><div class="muted" style="margin-top:4px;word-break:break-all;">Pairing URI: <code>${escapeHTML(uri)}</code></div>`;
      }
      setStatus(`Paired browser Ring ${ring.identity.ring_id} (public key only)`);
    } catch (err) {
      setStatus(`Ring pair failed: ${(err         ).message}`, true);
    }
  });

  function renderV2Survivors(summaryHeader = "")       {
    const outEl = document.getElementById("v2-ring-output");
    if (!outEl) return;
    if (v2Survivors.length === 0) {
      if (summaryHeader) outEl.innerHTML = summaryHeader;
      return;
    }
    const cards = v2Survivors
      .map(
        (s, i) => `
      <div class="node" style="margin-top:8px;">
        <div class="node-header">
          <strong>#${i + 1} ${escapeHTML(s.branch_id)}</strong>
          <div>
            <span class="pill pass">${escapeHTML(s.driver)} · ${s.duration_ms}ms</span>
            ${s.frozen ? `<span class="pill">FROZEN ${s.freeze_ms ?? 0}ms (0 RAM)</span>` : ""}
          </div>
        </div>
        <div class="muted" style="margin:4px 0;">
          Policy=<code>${escapeHTML(s.proof.brief.policy_version || "policy-v3.1")}</code> | Rev=<code>${escapeHTML(s.proof.revision || s.proof.brief.revision || "r0")}</code> | Base=<code>${escapeHTML(s.proof.brief.base)}</code> | Files: ${escapeHTML(s.proof.brief.files_changed.join(", ") || "none")} | Taint=${s.proof.brief.taint_level} | Residual=${s.proof.brief.residual_count}
        </div>
        <div class="muted" style="margin:4px 0;">
          ${
            s.proof.brief.draft_previews && s.proof.brief.draft_previews.length > 0
              ? `<span class="pill fail">OUTBOX (${s.proof.brief.draft_previews.length})</span> ${s.proof.brief.draft_previews.map((p) => `<code>${escapeHTML(p)}</code>`).join(" · ")}`
              : `<span class="pill pass">OUTBOX: 0 (no external side effects)</span>`
          }
        </div>
        <pre style="max-height:140px;">${escapeHTML(s.output || "(no stdout)")}</pre>
        <div class="node-actions" style="margin-top:6px;">
          <button class="btn-sm primary" data-v2-pick="${escapeHTML(s.branch_id)}">&#9989; Pick &amp; Sign Local Seal</button>
          <button class="btn-sm danger" data-v2-reject="${escapeHTML(s.branch_id)}">Reject</button>
        </div>
      </div>`
      )
      .join("");
    outEl.innerHTML = summaryHeader + cards;

    outEl.querySelectorAll                   ("[data-v2-pick]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.v2Pick;
        const chosen = v2Survivors.find((x) => x.branch_id === id);
        if (!chosen) return;
        try {
          const ring = await ensureBrowserRing();
          const presence = await requireUserPresence(ring.identity, chosen.proof);
          const seal = await signRingSeal(ring.privateKey, ring.identity, chosen.proof);
          const col = await api                      ("POST", "/v2/collapse", {
            branch_id: chosen.branch_id,
            seal,
          });
          v2Survivors = [];
          outEl.innerHTML = `<span class="pill pass">COLLAPSED</span> Picked <code>${escapeHTML(chosen.branch_id)}</code> &amp; Dual-Signed (${escapeHTML(presence)}) by Judge + Local Ring <code>${escapeHTML(seal.ring_id)}</code> &rarr; NewBase=<code>${escapeHTML(col.new_base)}</code>`;
          setStatus(`Dual-custody Collapse committed (${presence}) -> NewBase=${col.new_base}`);
        } catch (err) {
          setStatus(`Collapse failed: ${(err         ).message}`, true);
        }
      });
    });

    outEl.querySelectorAll                   ("[data-v2-reject]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.v2Reject;
        if (!id) return;
        try {
          await api("POST", "/v2/discard", { branch_id: id, reason: "rejected in human review" });
          v2Survivors = v2Survivors.filter((x) => x.branch_id !== id);
          renderV2Survivors(`<span class="pill">Discarded ${escapeHTML(id)} (Scar recorded)</span>`);
          setStatus(`Discarded candidate ${id}`);
        } catch (err) {
          setStatus(`Discard failed: ${(err         ).message}`, true);
        }
      });
    });
  }

  document.getElementById("btn-v2-evolve")?.addEventListener("click", async () => {
    const outEl = document.getElementById("v2-ring-output");
    const cmd = (document.getElementById("v2-cmd")                           )?.value.trim() ?? "";
    const rule = (document.getElementById("v2-rule")                           )?.value.trim() ?? "";
    const imageName = (document.getElementById("v2-image")                           )?.value.trim() || "pi-agent";
    const highRisk = (document.getElementById("v2-high-risk")                           )?.checked ?? true;
    const countVal = Number((document.getElementById("v2-count")                           )?.value ?? "1");
    const count = Math.max(1, Math.min(5, Number.isFinite(countVal) ? countVal : 1));
    const judgeMode = (document.getElementById("v2-judge-mode")                            )?.value ?? "human";
    const keepAll = judgeMode === "human";
    if (!cmd) return;

    setStatus(`Launching ${count} parallel ${highRisk ? "KVM MicroVM" : "Container"} box(es) (${judgeMode} judge)...`);
    try {
      const ring = await ensureBrowserRing();
      await api("POST", "/v2/rings", ring.identity);
      const res = await api  
                        
                           
                                  
                                
                           
                                  
                                 
                             
                            
                                                                                                                                           
        ("POST", "/v2/race", {
        race: {
          count,
          keep_all_survivors: keepAll,
          freeze_winner: true,
          goal: {
            objective: "Browser Ring parallel task",
            high_risk: highRisk,
            issued_by_ring: ring.identity.ring_id,
            rules: { id: keepAll ? "human-safety-check" : "auto-rule", command: rule, explicit_na: keepAll && !rule },
          },
          candidates: [{ image_name: imageName, command: cmd }],
        },
      });

      if (res.survivors && res.survivors.length > 0) {
        v2Survivors = res.survivors;
      } else if (res.winner_branch_id && res.winner_proof) {
        const winOut = res.outcomes.find((o) => o.branch_id === res.winner_branch_id);
        v2Survivors = [
          {
            branch_id: res.winner_branch_id,
            driver: winOut?.driver ?? (highRisk ? "vm" : "container"),
            duration_ms: winOut?.duration_ms ?? res.duration_ms,
            output: winOut?.output ?? "",
            frozen: Boolean(res.winner_frozen),
            freeze_ms: res.freeze_ms,
            proof: res.winner_proof,
          },
        ];
      } else {
        v2Survivors = [];
      }

      if (v2Survivors.length > 0) {
        renderV2Survivors(
          `<div><span class="pill pass">${v2Survivors.length} SURVIVOR(S) READY</span> <span class="muted">mode=${escapeHTML(res.judge_mode)} · pruned=${res.pruned_count} · total=${res.duration_ms}ms</span></div>`
        );
        setStatus(`Ready: ${v2Survivors.length} candidate(s) frozen to 0 RAM — compare and click Pick & Sign Local Seal`);
      } else if (outEl) {
        const reasons = res.outcomes.map((o) => `${o.branch_id}: ${o.scar_reason ?? o.status}`).join("\n");
        outEl.innerHTML = `<span class="pill fail">ALL ${res.pruned_count} PRUNED -> SCAR</span><pre>${escapeHTML(reasons)}</pre>`;
        setStatus(`All ${res.pruned_count} branch(es) pruned by offline Judge`, true);
      }
    } catch (err) {
      setStatus(`Parallel launch failed: ${(err         ).message}`, true);
    }
  });
}

window.addEventListener("DOMContentLoaded", () => {
  wireEvents();
  void refreshList();
  void pollApprovals();
  window.setInterval(() => {
    void pollApprovals();
  }, 1500);
});
