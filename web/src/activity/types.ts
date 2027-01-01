import type { AgentKeyName } from "../actor-name";
import type { FailureKind } from "../failure";
import type { Access, Audit, Site } from "../types";

// Shared shapes for the activity page and its view modules.
export type ActivityContext = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  handleError: (error: unknown) => Promise<void>;
  canManage: () => boolean;
};
export type AccessPage = { rows: Access[]; next_cursor: string };
export type AuditPage = { rows: Audit[]; next_cursor: string };
export type SavedSearch = {
  id: number;
  name: string;
  filters: Record<string, string>;
};
export type PolicyName = { id: number; name: string };
export type ActivityState = {
  accessRows: Access[];
  auditRows: Audit[];
  savedSearches: SavedSearch[];
  renamingId: number;
  accessCursor: string;
  auditCursor: string;
  sites: Site[];
  agentKeys: AgentKeyName[];
  policyNames: PolicyName[];
  auditFailure: FailureKind | null;
  accessFailure: FailureKind | null;
  searchesFailure: FailureKind | null;
  moreOpen: boolean;
};
