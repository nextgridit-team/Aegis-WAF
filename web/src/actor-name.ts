import { esc } from "./ui";

export type AgentKeyName = { id: number; name: string };

const agentActor = /^agent-key:(\d+)$/;

// actorLabel renders an audit actor for display. An agent API key's actor is
// "agent-key:<id>"; the audit rows store only the id, so the key's name is
// looked up from the key list and shown with the id in a tooltip. A key that
// is gone (or could not be loaded) keeps a readable fallback.
export function actorLabel(actor: string, keys: AgentKeyName[] = []): string {
  const match = agentActor.exec(actor || "");
  if (!match) return esc(actor);
  const id = Number(match[1]);
  const key = keys.find((item) => item.id === id);
  if (!key) return `Agent key ${id}`;
  return `<span title="Agent key ${id}">${esc(key.name)} (key ${id})</span>`;
}
