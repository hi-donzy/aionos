import {
  buildPairingURI,
  getOrCreateBrowserRing,
  requireUserPresence,
  signRingSeal,
  type BrowserRingHandle,
  type JudgeProof,
} from "./ring_crypto.js";

interface ApprovalRequest {
  id: string;
  sessionID: string;
  method: string;
  targetHost: string;
  targetPath: string;
  reason: string;
  createdAt: string;
}

interface ArchitectureInfo {
  os: string;
  kernel: string;
  version: string;
  modules: string[];
  microVMReady: boolean;
  containerReady: boolean;
  judgeMode: string;
  pairedRings: number;
  judgeID: string;
  baseState: string;
  logEntries: number;
}

interface CandidateSummary {
  branch_id: string;
  goal_id: string;
  composed_from?: string[];
  proof: JudgeProof;
  read_set?: string[];
  read_set_known: boolean;
}

interface GateObligation {
  id: string;
  box_id: string;
  connector: string;
  operation: string;
  target: string;
  slot_key?: string;
  status: string;
  error?: string;
}

interface PendingResponse {
  revision: string;
  base: string;
  candidates: CandidateSummary[];
  obligations: GateObligation[];
}

interface LogEntry {
  seq: number;
  kind: string;
  task_id?: string;
  tx_id?: string;
  revision?: string;
  base_state?: string;
  status?: string;
  summary: string;
  taint_level: number;
  created_at: string;
}

interface RaceMeta {
  driver: string;
  duration_ms: number;
  output: string;
  frozen: boolean;
  freeze_ms?: number;
}

const TOKEN_KEY = "bole_api_token";
const REPO_KEY = "bole_repo_dir";

let pendingApprovals: ApprovalRequest[] = [];
let pendingState: PendingResponse = { revision: "r0", base: "", candidates: [], obligations: [] };
let browserRingPromise: Promise<BrowserRingHandle> | null = null;
const raceMetaByBranch = new Map<string, RaceMeta>();

function getToken(): string {
  return window.localStorage.getItem(TOKEN_KEY) ?? "";
}

function getRepoDir(): string {
  const input = document.getElementById("input-repo") as HTMLInputElement | null;
  return input ? input.value.trim() : window.localStorage.getItem(REPO_KEY) ?? "";
}

function repoQuery(): string {
  const repoDir = getRepoDir();
  return repoDir ? `?repoDir=${encodeURIComponent(repoDir)}` : "";
}

function ensureBrowserRing(): Promise<BrowserRingHandle> {
  if (!browserRingPromise) {
    browserRingPromise = getOrCreateBrowserRing("browser-web-ring0").catch((err) => {
      browserRingPromise = null;
      throw err;
    });
  }
  return browserRingPromise;
}

async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const tok = getToken();
  if (tok) {
    headers["Authorization"] = `Bearer ${tok}`;
  }
  const res = await fetch(path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) {
    throw new Error(data?.error ?? `HTTP ${res.status}`);
  }
  return data as T;
}

function setStatus(msg: string, isError = false): void {
  const el = document.getElementById("status-bar");
  if (!el) return;
  el.textContent = msg;
  el.className = isError ? "status error" : "status ok";
}

function escapeHTML(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function shortHash(s: string): string {
  return s.length > 12 ? s.slice(0, 12) : s;
}

async function refreshArchitecture(): Promise<void> {
  const bar = document.getElementById("arch-bar");
  if (!bar) return;
  try {
    const a = await api<ArchitectureInfo>("GET", "/v2/architecture");
    bar.innerHTML = [
      `<strong>${escapeHTML(a.os)} / ${escapeHTML(a.kernel)} ${escapeHTML(a.version)}</strong>`,
      `<span>Judge: <code>${escapeHTML(a.judgeMode)}</code></span>`,
      `<span class="pill ${a.microVMReady ? "pass" : ""}">KVM ${a.microVMReady ? "READY" : "OFF"}</span>`,
      `<span class="pill ${a.containerReady ? "pass" : ""}">CTR ${a.containerReady ? "READY" : "OFF"}</span>`,
      `<span>Rings: <strong>${a.pairedRings}</strong></span>`,
      `<span>Log: <strong>${a.logEntries}</strong></span>`,
    ].join("");
  } catch (err) {
    bar.innerHTML = `<span class="pill fail">DISCONNECTED</span> <span>${escapeHTML((err as Error).message)}</span>`;
  }
}

function renderApprovals(): void {
  const el = document.getElementById("approval-banner");
  if (!el) return;
  if (pendingApprovals.length === 0) {
    el.innerHTML = "";
    return;
  }
  el.innerHTML = pendingApprovals
    .map(
      (a) => `
      <div class="approval-item">
        <div>
          <span class="pill fail">EGRESS PAUSED</span>
          <strong>${escapeHTML(a.method)} ${escapeHTML(a.targetHost + a.targetPath)}</strong>
          <span class="muted">(${escapeHTML(a.sessionID)} · ${escapeHTML(a.reason)})</span>
        </div>
        <div class="actions" style="margin-top:0;">
          <button class="btn-sm primary" data-approve-id="${escapeHTML(a.id)}" data-action="approve">Allow Once</button>
          <button class="btn-sm danger" data-approve-id="${escapeHTML(a.id)}" data-action="deny">Deny</button>
        </div>
      </div>`
    )
    .join("");

  el.querySelectorAll<HTMLButtonElement>("button[data-approve-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.approveId!;
      const action = btn.dataset.action === "approve" ? "approve" : "deny";
      try {
        await api("POST", `/approvals/${encodeURIComponent(id)}/${action}`);
        setStatus(action === "approve" ? `Approved egress ${id} once` : `Denied egress ${id}`);
        await pollApprovals();
      } catch (err) {
        setStatus(`Approval decision failed: ${(err as Error).message}`, true);
      }
    });
  });
}

async function pollApprovals(): Promise<void> {
  try {
    pendingApprovals = (await api<ApprovalRequest[]>("GET", "/approvals")) ?? [];
    renderApprovals();
  } catch {
    // ignore transient poll errors (e.g., before token unlock)
  }
}

function renderPending(): void {
  const metaEl = document.getElementById("pending-meta");
  const obEl = document.getElementById("pending-obligations");
  const listEl = document.getElementById("pending-list");
  if (!listEl) return;

  const candidates = pendingState.candidates ?? [];
  const obligations = pendingState.obligations ?? [];
  if (metaEl) {
    metaEl.innerHTML = `Rev=<code>${escapeHTML(pendingState.revision || "r0")}</code> · Base=<code>${escapeHTML(shortHash(pendingState.base || ""))}</code> · Candidates=<strong>${candidates.length}</strong>`;
  }

  if (obEl) {
    obEl.innerHTML = obligations.length
      ? obligations
          .map(
            (o) => `
          <div class="card" style="border-color:#d2992266;">
            <span class="pill warn">OBLIGATION ${escapeHTML(o.status)}</span>
            <strong>${escapeHTML(o.connector)}:${escapeHTML(o.operation)}</strong>
            <code>${escapeHTML(o.target)}</code>
            ${o.slot_key ? `<span class="muted">slot=${escapeHTML(o.slot_key)}</span>` : ""}
            ${o.error ? `<div class="muted">${escapeHTML(o.error)}</div>` : ""}
          </div>`
          )
          .join("")
      : "";
  }

  if (candidates.length === 0) {
    listEl.innerHTML = `<div class="empty">No verified candidates waiting for Ring Seal. Launch boxes below or run <code>bole evolve</code> / <code>bole mcp</code>.</div>`;
    return;
  }

  listEl.innerHTML = candidates
    .map((c, idx) => {
      const b = c.proof.brief;
      const rev = c.proof.revision || b.revision || pendingState.revision || "r0";
      const policy = b.policy_version || "policy-v3.1";
      const files = b.files_changed?.length ? b.files_changed.join(", ") : "(none)";
      const reads = c.read_set_known
        ? `Known (${c.read_set?.length ? c.read_set.join(", ") : "empty"})`
        : "Unknown";
      const drafts = b.draft_previews ?? [];
      const outboxHTML = drafts.length
        ? `<span class="pill fail">OUTBOX (${drafts.length})</span> ${drafts
            .map((p) => `<code>${escapeHTML(p)}</code>`)
            .join(" · ")}`
        : `<span class="pill pass">OUTBOX: 0 (no external side effects)</span>`;
      const meta = raceMetaByBranch.get(c.branch_id);
      const runPills = meta
        ? `<span class="pill pass">${escapeHTML(meta.driver)} · ${meta.duration_ms}ms</span> ${
            meta.frozen ? `<span class="pill">FROZEN ${meta.freeze_ms ?? 0}ms (0 RAM)</span>` : ""
          }`
        : `<span class="pill pass">VERIFIED</span>`;
      const composed = c.composed_from?.length
        ? `<span class="pill">COMPOSED: ${escapeHTML(c.composed_from.join(" + "))}</span>`
        : "";
      const outputText = meta?.output || c.proof.probe_output || "";

      return `
      <div class="card">
        <div class="card-head">
          <div>
            <strong>#${idx + 1} ${escapeHTML(c.branch_id)}</strong>
            <span class="muted">goal=<code>${escapeHTML(c.goal_id)}</code></span>
            ${composed}
          </div>
          <div>${runPills}</div>
        </div>
        <div class="meta">
          Policy=<code>${escapeHTML(policy)}</code> | Rev=<code>${escapeHTML(rev)}</code> | Base=<code>${escapeHTML(b.base)}</code> | Rule=<code>${escapeHTML(b.rule_id || "n/a")}</code> | Taint=<strong>${b.taint_level}</strong> | Residual=<strong>${b.residual_count}</strong>
        </div>
        <div class="meta">
          FilesChanged: <code>${escapeHTML(files)}</code>
        </div>
        <div class="meta">
          ReadSet: <code>${escapeHTML(reads)}</code>
        </div>
        <div class="meta">${outboxHTML}</div>
        ${outputText ? `<pre>${escapeHTML(outputText)}</pre>` : ""}
        <div class="actions">
          <button class="btn-sm primary" data-pick="${escapeHTML(c.branch_id)}">&#9989; Pick &amp; Sign Local Seal</button>
          <button class="btn-sm danger" data-reject="${escapeHTML(c.branch_id)}">Reject</button>
        </div>
      </div>`;
    })
    .join("");

  listEl.querySelectorAll<HTMLButtonElement>("[data-pick]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.pick;
      const chosen = (pendingState.candidates ?? []).find((x) => x.branch_id === id);
      if (!chosen) return;
      try {
        const ring = await ensureBrowserRing();
        const presence = await requireUserPresence(ring.identity, chosen.proof);
        const seal = await signRingSeal(ring.privateKey, ring.identity, chosen.proof);
        const col = await api<{ new_base: string; new_revision?: string }>("POST", "/v2/collapse", {
          repo_dir: getRepoDir(),
          branch_id: chosen.branch_id,
          seal,
        });
        raceMetaByBranch.delete(chosen.branch_id);
        setStatus(
          `Collapsed ${chosen.branch_id} (${presence}) -> rev=${col.new_revision ?? ""} base=${shortHash(col.new_base)}`
        );
        await refreshAll();
      } catch (err) {
        setStatus(`Collapse failed: ${(err as Error).message}`, true);
      }
    });
  });

  listEl.querySelectorAll<HTMLButtonElement>("[data-reject]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.reject;
      if (!id) return;
      try {
        await api("POST", "/v2/discard", {
          repo_dir: getRepoDir(),
          branch_id: id,
          reason: "rejected in human review",
        });
        raceMetaByBranch.delete(id);
        setStatus(`Discarded candidate ${id} (Scar recorded)`);
        await refreshAll();
      } catch (err) {
        setStatus(`Discard failed: ${(err as Error).message}`, true);
      }
    });
  });
}

async function refreshPending(): Promise<void> {
  try {
    pendingState = await api<PendingResponse>("GET", `/v2/pending${repoQuery()}`);
    renderPending();
  } catch (err) {
    const listEl = document.getElementById("pending-list");
    if (listEl) {
      listEl.innerHTML = `<div class="empty">Unable to load /v2/pending: ${escapeHTML((err as Error).message)}</div>`;
    }
  }
}

async function refreshLog(): Promise<void> {
  const el = document.getElementById("log-table");
  const metaEl = document.getElementById("log-meta");
  if (!el) return;
  try {
    const entries = (await api<LogEntry[]>("GET", `/v2/log${repoQuery()}`)) ?? [];
    if (metaEl) {
      metaEl.textContent = `${entries.length} entry(s)`;
    }
    if (entries.length === 0) {
      el.innerHTML = `<div class="empty">No ledger entries recorded yet.</div>`;
      return;
    }
    const recent = entries.slice(-25).reverse();
    const rows = recent
      .map(
        (e) => `
        <tr>
          <td>#${e.seq}</td>
          <td><span class="pill ${e.kind === "committed" ? "pass" : e.kind === "scar" ? "fail" : ""}">${escapeHTML(e.kind)}</span></td>
          <td><code>${escapeHTML(e.revision || e.tx_id || "-")}</code></td>
          <td><code>${escapeHTML(shortHash(e.base_state || "-"))}</code></td>
          <td>${e.taint_level}</td>
          <td>${escapeHTML(e.summary)}</td>
        </tr>`
      )
      .join("");
    el.innerHTML = `<table><thead><tr><th>Seq</th><th>Kind</th><th>Rev / Tx</th><th>Base</th><th>Taint</th><th>Summary</th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (err) {
    el.innerHTML = `<div class="empty">Unable to load /v2/log: ${escapeHTML((err as Error).message)}</div>`;
  }
}

async function refreshAll(): Promise<void> {
  await Promise.all([refreshArchitecture(), refreshPending(), refreshLog(), pollApprovals()]);
}

function wireEvents(): void {
  const tokInput = document.getElementById("input-token") as HTMLInputElement | null;
  if (tokInput) tokInput.value = getToken();

  const repoInput = document.getElementById("input-repo") as HTMLInputElement | null;
  if (repoInput) {
    repoInput.value = window.localStorage.getItem(REPO_KEY) ?? "";
    repoInput.addEventListener("change", () => {
      window.localStorage.setItem(REPO_KEY, repoInput.value.trim());
      void refreshAll();
    });
  }

  document.getElementById("btn-save-token")?.addEventListener("click", () => {
    if (tokInput) window.localStorage.setItem(TOKEN_KEY, tokInput.value.trim());
    if (repoInput) window.localStorage.setItem(REPO_KEY, repoInput.value.trim());
    setStatus("API Token saved locally in browser.");
    void refreshAll();
  });

  document.getElementById("btn-refresh")?.addEventListener("click", () => {
    if (repoInput) window.localStorage.setItem(REPO_KEY, repoInput.value.trim());
    void refreshAll();
  });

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
      setStatus((err as Error).message, true);
    });

  document.getElementById("btn-ring-enroll")?.addEventListener("click", async () => {
    try {
      const ring = await ensureBrowserRing();
      await api("POST", "/v2/rings", ring.identity);
      const uri = buildPairingURI(ring.identity, window.location.origin);
      const outEl = document.getElementById("v2-ring-output");
      if (outEl) {
        outEl.innerHTML = `<span class="pill pass">PAIRED</span> <code>${escapeHTML(ring.identity.ring_id)}</code><div class="muted" style="margin-top:4px;word-break:break-all;">Pairing URI: <code>${escapeHTML(uri)}</code></div>`;
      }
      setStatus(`Paired browser Ring ${ring.identity.ring_id} (public key only)`);
      await refreshArchitecture();
    } catch (err) {
      setStatus(`Ring pair failed: ${(err as Error).message}`, true);
    }
  });

  document.getElementById("btn-v2-evolve")?.addEventListener("click", async () => {
    const outEl = document.getElementById("v2-ring-output");
    const cmd = (document.getElementById("v2-cmd") as HTMLInputElement | null)?.value.trim() ?? "";
    const rule = (document.getElementById("v2-rule") as HTMLInputElement | null)?.value.trim() ?? "";
    const imageName = (document.getElementById("v2-image") as HTMLInputElement | null)?.value.trim() || "dev-alpine";
    const highRisk = (document.getElementById("v2-high-risk") as HTMLInputElement | null)?.checked ?? false;
    const countVal = Number((document.getElementById("v2-count") as HTMLInputElement | null)?.value ?? "1");
    const count = Math.max(1, Math.min(5, Number.isFinite(countVal) ? countVal : 1));
    const judgeMode = (document.getElementById("v2-judge-mode") as HTMLSelectElement | null)?.value ?? "human";
    const keepAll = judgeMode === "human";
    if (!cmd) return;

    setStatus(`Launching ${count} parallel ${highRisk ? "KVM MicroVM" : "Container"} box(es) (${judgeMode} judge)...`);
    try {
      const ring = await ensureBrowserRing();
      await api("POST", "/v2/rings", ring.identity);
      const res = await api<{
        judge_mode: string;
        winner_branch_id?: string;
        winner_frozen?: boolean;
        freeze_ms?: number;
        survivors?: Array<{ branch_id: string; driver: string; duration_ms: number; output: string; frozen: boolean; freeze_ms?: number }>;
        pruned_count: number;
        duration_ms: number;
        outcomes: Array<{ branch_id: string; driver: string; status: string; duration_ms: number; output?: string; scar_reason?: string }>;
      }>("POST", "/v2/race", {
        repo_dir: getRepoDir(),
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

      for (const s of res.survivors ?? []) {
        raceMetaByBranch.set(s.branch_id, {
          driver: s.driver,
          duration_ms: s.duration_ms,
          output: s.output,
          frozen: s.frozen,
          freeze_ms: s.freeze_ms,
        });
      }
      if (!res.survivors?.length && res.winner_branch_id) {
        const winOut = res.outcomes.find((o) => o.branch_id === res.winner_branch_id);
        raceMetaByBranch.set(res.winner_branch_id, {
          driver: winOut?.driver ?? (highRisk ? "vm" : "container"),
          duration_ms: winOut?.duration_ms ?? res.duration_ms,
          output: winOut?.output ?? "",
          frozen: Boolean(res.winner_frozen),
          freeze_ms: res.freeze_ms,
        });
      }

      const survivorCount = res.survivors?.length ?? (res.winner_branch_id ? 1 : 0);
      if (outEl) {
        if (survivorCount > 0) {
          outEl.innerHTML = `<span class="pill pass">${survivorCount} SURVIVOR(S) READY</span> <span class="muted">mode=${escapeHTML(res.judge_mode)} · pruned=${res.pruned_count} · total=${res.duration_ms}ms — review &amp; sign above.</span>`;
        } else {
          const reasons = res.outcomes.map((o) => `${o.branch_id}: ${o.scar_reason ?? o.status}`).join("\n");
          outEl.innerHTML = `<span class="pill fail">ALL ${res.pruned_count} PRUNED -> SCAR</span><pre>${escapeHTML(reasons)}</pre>`;
        }
      }
      setStatus(
        survivorCount > 0
          ? `Ready: ${survivorCount} verified candidate(s) loaded in Pending Candidates`
          : `All ${res.pruned_count} branch(es) pruned by offline Judge`,
        survivorCount === 0
      );
      await refreshAll();
    } catch (err) {
      setStatus(`Parallel launch failed: ${(err as Error).message}`, true);
    }
  });
}

window.addEventListener("DOMContentLoaded", () => {
  wireEvents();
  void refreshAll();
  window.setInterval(() => {
    void pollApprovals();
  }, 1500);
});
