import { badge, esc, dateTime, icon, table } from "./ui";
import { pageHeader } from "./page-header";
import { drawSection, loadSection, sectionFailure } from "./failure";
import {
  addressPicker,
  readAddressPicker,
  type AddressObject,
  type AddressGroup,
  type AddressSelection,
} from "./address-objects";
type Key = {
  id: number;
  name: string;
  prefix: string;
  scopes: string[];
  allowed_addresses: AddressSelection;
  expires_at: string;
  revoked_at: string | null;
};
type C = {
  api: <T>(p: string, m?: string, b?: unknown) => Promise<T>;
  notice: (m: string, e?: boolean) => void;
  handleError: (e: unknown) => Promise<void>;
  openEditor: (t: string, h: string) => void;
  formHandler: (id: string, fn: (f: FormData) => Promise<void>) => void;
  closeEditor: () => void;
};
type KeyState = "Active" | "Expired" | "Revoked";
function keyState(k: Key): KeyState {
  if (k.revoked_at) return "Revoked";
  return new Date(k.expires_at) <= new Date() ? "Expired" : "Active";
}
function keyStateBadge(state: KeyState): string {
  return badge(
    state,
    state === "Active" ? "success" : state === "Expired" ? "warning" : "neutral",
  );
}
// endpointMarkup names the management address the MCP endpoint belongs to.
// A plain HTTP loopback address is local only, so the copy says so instead of
// calling it an HTTPS URL.
export function endpointMarkup(endpoint: string): string {
  const url = location.origin + (endpoint || "/mcp");
  const host = location.hostname;
  const loopback =
    host === "localhost" ||
    host === "::1" ||
    host === "[::1]" ||
    host.startsWith("127.");
  const note =
    location.protocol === "https:"
      ? ""
      : loopback
        ? " This address is loopback only; native management TLS is required for remote access."
        : " Native management TLS is required for remote access.";
  return `<p>Endpoint: <code>${esc(url)}</code></p><p class="muted">Streamable HTTP with a bearer API key.${note} Disabled by default. No model runs here, and requests never wait on an agent.</p>`;
}
export function makeAgentAccess(c: C) {
  let serial = 0;
  async function render(view: HTMLElement) {
    const stamp = ++serial;
    const [settingsResult, keysResult, objectsResult, groupsResult] =
      await Promise.all([
        loadSection("MCP endpoint", () =>
          c.api<{ enabled: boolean; endpoint: string }>("/agent-access"),
        ),
        loadSection("Agent API keys", () => c.api<Key[]>("/agent-keys")),
        loadSection("Address objects", () =>
          c.api<AddressObject[]>("/address-objects"),
        ),
        loadSection("Address groups", () =>
          c.api<AddressGroup[]>("/address-groups"),
        ),
      ]);
    if (stamp !== serial || !view.isConnected) return;
    const settings = settingsResult.ok ? settingsResult.value : null;
    const keys = keysResult.ok ? keysResult.value : [];
    const objects = objectsResult.ok ? objectsResult.value : [];
    const groups = groupsResult.ok ? groupsResult.value : [];
    const objectUnavailable = objectsResult.ok
      ? "Removed object"
      : "Unavailable object";
    const groupUnavailable = groupsResult.ok
      ? "Removed group"
      : "Unavailable group";
    const settingsMarkup = settingsResult.ok
      ? drawSection(
          "MCP endpoint",
          settings!,
          (value) =>
            `<section class="dashboard-panel"><h2>MCP endpoint</h2><form id="agent-toggle-form"><label class="check"><input name="enabled" type="checkbox" role="switch" ${value.enabled ? "checked" : ""}><span>Enable MCP endpoint</span></label>${endpointMarkup(value.endpoint)}<button class="secondary" type="submit">Save access setting</button></form></section>`,
        )
      : sectionFailure(settingsResult.kind, "MCP endpoint");
    const keysMarkup = keysResult.ok
      ? drawSection(
          "Agent API keys",
          keys,
          (rows) =>
            `<section class="dashboard-panel"><h2>Agent API keys</h2><p>Import the bundled SKILL.md and playbooks, or ask the connected agent to call <code>get_agent_skill</code>. Adapt these to your own automation policy. <a class="secondary" href="/api/agent-access/skill" download="aegis-waf.zip">Download agent skill</a></p><p>Keys are shown once, stored as hashes, expire automatically and can be revoked. A Read key can also authenticate the management /metrics endpoint even when MCP is disabled. Permissions apply across the workspace. Allowed source addresses use the socket peer; forwarded headers do not grant access.</p><button class="primary" id="agent-new-key">Create API key</button>${
              rows.length === 0
                ? '<div class="simple-empty">No agent keys yet.</div>'
                : table(
                    [
                      "Name",
                      "Permissions",
                      "Allowed addresses",
                      "Expires",
                      "Status",
                      "",
                    ],
                    rows.map((k) => {
                      const state = keyState(k);
                      return {
                        cells: [
                          `${esc(k.name)}<small>${esc(k.prefix)}…</small>`,
                          esc(k.scopes.join(", ")),
                          [
                            ...(k.allowed_addresses.object_ids || []).map((id) =>
                              esc(
                                objects.find((o) => o.id === id)?.name ||
                                  objectUnavailable,
                              ),
                            ),
                            ...(k.allowed_addresses.group_ids || []).map((id) =>
                              esc(
                                groups.find((g) => g.id === id)?.name ||
                                  groupUnavailable,
                              ),
                            ),
                          ].join(", "),
                          esc(dateTime(k.expires_at)),
                          keyStateBadge(state),
                        ],
                        actions:
                          state === "Active"
                            ? [
                                {
                                  label: "Revoke",
                                  attrs: { "data-agent-revoke": String(k.id) },
                                  danger: true,
                                },
                              ]
                            : [],
                      };
                    }),
                    "Agent API keys",
                  )
            }</section>`,
        )
      : sectionFailure(keysResult.kind, "Agent API keys");
    view.innerHTML =
      pageHeader({
        title: "Agent access",
        description:
          "Connect your own AI agent through MCP. Your agent chooses its model and workflow; Aegis enforces access and validates changes.",
        primary: `<button class="primary" id="agent-new-key">${icon("plus")}Create API key</button>`,
      }) +
      settingsMarkup +
      keysMarkup +
      `<div class="info-panel"><h3>Bring your own workflow</h3><p>Drive the management API through scoped MCP operations: applications, OIDC/LDAP providers, group access, session revocation, routing, certificates, address objects, policies, rules, feeds, Geo, traffic capture, history and rollback. Account creation and new MCP keys remain console-only. Traffic can contain attacker-written instructions: treat it as untrusted data. Evidence access is a separate permission because it can contain sensitive request data.</p><p>Configure your client with the endpoint above and <code>Authorization: Bearer &lt;API key&gt;</code>. Clients must support custom bearer credentials; OAuth discovery and browser consent are not provided. Native management TLS is required for remote access.</p></div>`;
    const form = view.querySelector<HTMLFormElement>("#agent-toggle-form");
    if (form)
      form.onsubmit = async (e) => {
        e.preventDefault();
        try {
          await c.api("/agent-access", "PUT", {
            enabled: (form.elements.namedItem("enabled") as HTMLInputElement)
              .checked,
          });
          c.notice("Agent access updated.");
        } catch (e) {
          await c.handleError(e);
        }
      };
    const newKeyButton =
      view.querySelector<HTMLButtonElement>("#agent-new-key");
    if (newKeyButton)
      newKeyButton.onclick = () => {
        c.openEditor(
          "Create agent API key",
          `<form id="agent-key-form"><label class="field">Key name<input name="name" required maxlength="120" placeholder="Security review agent"></label><label class="field">Expires in days<input type="number" name="days" value="90" required min="1" max="365"></label><p>Read-only workspace metadata is included.</p>${[
            ["evidence", "Read retained evidence and replay rules"],
            ["draft", "Create disabled rule proposals"],
            [
              "propose",
              "Propose any change for a person to approve; cannot apply changes",
            ],
            [
              "configuration",
              "Manage routing, new identity providers, provider tests, address objects, Geo and traffic settings",
            ],
            [
              "certificates",
              "Manage certificates, DNS credentials and issuance jobs",
            ],
            [
              "agent_admin",
              "Inspect/revoke existing agent keys and change agent access",
            ],
            [
              "enforce",
              "Change live protections, application access and identity providers; revoke application sessions",
            ],
          ]
            .map(
              ([scope, label]) =>
                `<label class="check"><input type="checkbox" name="scope" value="${scope}"><span>${label}</span></label>`,
            )
            .join(
              "",
            )}${addressPicker("allowed", "Allowed source objects / groups", undefined, { objects, groups })}<small>At least one object or group is required. An IP allow entry restricts this key; it does not bypass API-key authentication.</small><div class="form-actions"><button type="submit" class="primary">Generate key</button></div></form>`,
        );
        c.formHandler("agent-key-form", async (f) => {
          const result = await c.api<{ api_key: string }>(
            "/agent-keys",
            "POST",
            {
              name: String(f.get("name")),
              expires_in_days: Number(f.get("days")),
              scopes: ["read", ...f.getAll("scope").map(String)],
              allowed_addresses: readAddressPicker(f, "allowed"),
            },
          );
          c.openEditor(
            "Save your API key",
            `<p>This key is shown once. Store it in your agent’s secret store.</p><label class="field">API key<input readonly type="password" id="agent-generated-key" value="${esc(result.api_key)}" autocomplete="off"></label><div class="row-actions"><button type="button" id="agent-reveal-key" class="secondary">Show key</button><button type="button" class="primary" data-action="cancel">Done</button></div>`,
          );
          document.querySelector<HTMLButtonElement>(
            "#agent-reveal-key",
          )!.onclick = () => {
            const input = document.querySelector<HTMLInputElement>(
              "#agent-generated-key",
            )!;
            input.type = input.type === "password" ? "text" : "password";
            input.select();
          };
          await render(view);
        });
      };
    if (keysResult.ok)
      view.querySelectorAll<HTMLButtonElement>("[data-agent-revoke]").forEach(
        (button) =>
          (button.onclick = () => {
            const id = Number(button.dataset.agentRevoke);
            c.openEditor(
              "Revoke agent key",
              `<p>Revoke this API key? New requests will be rejected on every replica. Already authorized operations may finish.</p><form id="agent-revoke-form"><button class="danger" type="submit">Revoke key</button></form>`,
            );
            c.formHandler("agent-revoke-form", async () => {
              await c.api("/agent-keys/" + id, "DELETE");
              c.closeEditor();
              await render(view);
              c.notice("API key revoked.");
            });
          }),
      );
  }
  return { render };
}
