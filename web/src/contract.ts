export interface ProbeResult {
  name: string;
  passed: boolean;
  summary: string;
}

export interface FileChange {
  path: string;
  operation: "add" | "modify" | "delete";
  sha256?: string;
}

export interface FileDiff {
  path: string;
  operation: "add" | "modify" | "delete";
  diff: string;
}

export interface StagedAction {
  id: string;
  method: string;
  target_host: string;
  target_path: string;
  payload_sha256: string;
  created_at: string;
}

export interface CleanDelta {
  base_root: string;
  head_state: string;
  files: FileChange[] | null;
  staged_actions: StagedAction[] | null;
  digest: string;
}

export interface VerifiedContract {
  base_root: string;
  delta_digest: string;
  checks: ProbeResult[] | null;
  files_mutated: number;
  staged_outbox: number;
  residual_count: number;
  contract_digest: string;
  verified_at: string;
}

export interface VerifyResponse {
  delta: CleanDelta;
  contract: VerifiedContract;
}

export interface SandboxInfo {
  sandboxID: string;
  parentID?: string;
  templateID: string;
  alias?: string;
  repoDir: string;
  state: string;
  startedAt: string;
  endAt: string;
  cpuCount: number;
  memoryMB: number;
  vsockCID: number;
  envdVersion: string;
  bootMs: number;
}

export interface AttemptSummary {
  attempt: number;
  sandboxID: string;
  agentOutput: string;
  passed: boolean;
  failureNote?: string;
}

export interface TaskEvent {
  timestamp: string;
  kind: string;
  message: string;
}

export interface TaskRecord {
  taskID: string;
  status: "running" | "ready_to_apply" | "exhausted" | "failed";
  sandbox?: SandboxInfo;
  verify?: VerifyResponse;
  attempts: AttemptSummary[] | null;
  events: TaskEvent[] | null;
  error?: string;
  createdAt: string;
  updatedAt: string;
}

export interface ApprovalRequest {
  id: string;
  sessionID: string;
  method: string;
  targetHost: string;
  targetPath: string;
  reason: string;
  createdAt: string;
}

export interface TaskResult {
  taskID?: string;
  status: "ready_to_apply" | "exhausted" | "running" | "failed";
  sandbox?: SandboxInfo;
  verify?: VerifyResponse;
  attempts: AttemptSummary[];
}

export function canApplyContract(contract: VerifiedContract): boolean {
  const checks = contract.checks ?? [];
  if (checks.length === 0) return false;
  if (contract.residual_count !== 0) return false;
  return checks.every((c) => c.passed);
}
