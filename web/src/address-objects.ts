import type { ReadOptions } from "./data-store";
import { esc, helper, table } from "./ui";
import { pageHeader } from "./page-header";
import { emptyState } from "./empty-state";
import {
  drawSection,
  inlineCopy,
  loadArray,
  loadSection,
  logFailure,
  sectionFailure,
  UserError,
} from "./failure";
export type AddressSelection = { object_ids: number[]; group_ids: number[] };
export type AddressObject = {
  id: number;
  name: string;
  description: string;
  value: string;
  is_local?: boolean;
};
export type AddressGroup = {
  id: number;
  name: string;
  description: string;
  object_ids: number[];
};
export type AddressInventory = {
  objects: AddressObject[];
  groups: AddressGroup[];
};
export const emptyInventory: AddressInventory = { objects: [], groups: [] };
export function addressPicker(
  name: string,
  label: string,
  selection: Partial<AddressSelection> | undefined,
  inventory: AddressInventory,
) {
  const selected = new Set([
    ...(selection?.object_ids || []).map((id) => "o:" + id),
    ...(selection?.group_ids || []).map((id) => "g:" + id),
  ]);
  return `<label class="field">${esc(label)}<select multiple name="${esc(name)}" aria-label="${esc(label)}" size="4"><optgroup label="Address groups">${inventory.groups.map((g) => `<option value="g:${g.id}" ${selected.has("g:" + g.id) ? "selected" : ""}>${esc(g.name)} · ${g.object_ids.length} objects</option>`).join("")}</optgroup><optgroup label="Address objects">${inventory.objects.map((o) => `<option value="o:${o.id}" ${selected.has("o:" + o.id) ? "selected" : ""}>${esc(o.name)} · ${esc(o.value)}</option>`).join("")}</optgroup></select></label>${helper("Select objects or groups; Ctrl-click selects several.", "address-object")}`;
}
export function readAddressPicker(f: FormData, name: string): AddressSelection {
  const values = f.getAll(name).map(String);
  return {
    object_ids: values
      .filter((v) => v.startsWith("o:"))
      .map((v) => Number(v.slice(2))),
    group_ids: values
      .filter((v) => v.startsWith("g:"))
      .map((v) => Number(v.slice(2))),
  };
}
type C = {
  api: <T>(
    p: string,
    m?: string,
    b?: unknown,
    options?: ReadOptions,
  ) => Promise<T>;
  openEditor: (t: string, h: string) => void;
  closeEditor: () => void;
  formHandler: (id: string, fn: (f: FormData) => Promise<void>) => void;
  refresh: () => Promise<void>;
  notice: (m: string, e?: boolean) => void;
};
export function makeAddressObjects(c: C) {
  let inventory: AddressInventory = emptyInventory;
  async function load(options: ReadOptions = {}) {
    const [objects, groups] = await Promise.all([
      c.api<AddressObject[]>("/address-objects", "GET", undefined, options),
      c.api<AddressGroup[]>("/address-groups", "GET", undefined, options),
    ]);
    inventory = { objects, groups };
    return inventory;
  }
  async function render() {
    const [objectsResult, groupsResult, locationResult] = await Promise.all([
      loadArray("Address objects", () =>
        c.api<AddressObject[]>("/address-objects"),
      ),
      loadArray("Address groups", () =>
        c.api<AddressGroup[]>("/address-groups"),
      ),
      loadSection("Local network location", () =>
        c.api<{ public_ip: string; country: string; region: string }>(
          "/geolocation/local",
        ),
      ),
    ]);
    inventory = {
      objects: objectsResult.ok ? objectsResult.value : [],
      groups: groupsResult.ok ? groupsResult.value : [],
    };
    const location = locationResult.ok
      ? locationResult.value
      : { public_ip: "", country: "", region: "" };
    const localPanel = locationResult.ok
      ? drawSection(
          "Local network location",
          location,
          () =>
            `<section class="dashboard-panel"><h2>Local network location</h2><p>Use one public IP as the display-location reference for objects marked Local network. This does not change the actual client IP, trust, allowlists or Geo-blocking.</p><p>${location.public_ip ? `Reference: <strong>${esc(location.public_ip)}</strong> · ${esc(location.country || "Country unavailable; load Geo data from Dashboard")}${location.region ? " · " + esc(location.region) : ""}` : "No public IP reference configured."}</p><button class="secondary" data-action="address-local-location">Set local network location</button></section>`,
        )
      : sectionFailure(locationResult.kind, "Local network location");
    const objectsPanel = objectsResult.ok
      ? drawSection(
          "Address objects",
          inventory.objects,
          () =>
            `<section class="dashboard-panel"><h2>Objects</h2>${
              inventory.objects.length === 0
                ? emptyState({
                    description:
                      "Address objects you create appear here. Use New object to add an IP address or subnet.",
                  })
                : table(
                    ["Name", "Address / subnet", "Description", ""],
                    inventory.objects.map((o) => ({
                      cells: [
                        esc(o.name),
                        `<code>${esc(o.value)}</code>${o.is_local ? "<small>Local network</small>" : ""}`,
                        esc(o.description),
                      ],
                      actions: [
                        {
                          label: "Edit",
                          action: "address-object-edit",
                          id: o.id,
                          visible: true,
                        },
                        {
                          label: "Delete",
                          action: "address-object-delete",
                          id: o.id,
                          danger: true,
                        },
                      ],
                    })),
                    "Address objects",
                  )
            }</section>`,
        )
      : sectionFailure(objectsResult.kind, "Address objects");
    const groupsPanel = groupsResult.ok
      ? drawSection(
          "Address groups",
          inventory.groups,
          () =>
            `<section class="dashboard-panel"><h2>Groups</h2>${
              inventory.groups.length === 0
                ? emptyState({
                    description:
                      "Address groups collect related objects. Use New group to create one.",
                  })
                : table(
                    ["Name", "Members", ""],
                    inventory.groups.map((g) => ({
                      cells: [
                        `${esc(g.name)}<small>${esc(g.description)}</small>`,
                        g.object_ids
                          .map((id) =>
                            esc(
                              inventory.objects.find((o) => o.id === id)
                                ?.name || id,
                            ),
                          )
                          .join(", "),
                      ],
                      actions: [
                        {
                          label: "Edit",
                          action: "address-group-edit",
                          id: g.id,
                          visible: true,
                        },
                        {
                          label: "Delete",
                          action: "address-group-delete",
                          id: g.id,
                          danger: true,
                        },
                      ],
                    })),
                    "Address groups",
                  )
            }</section>`,
        )
      : sectionFailure(groupsResult.kind, "Address groups");
    return (
      pageHeader({
        title: "Address objects",
        description:
          "Reusable IP addresses and networks. Each object has one address or subnet; groups collect objects.",
        secondary: [
          '<button class="secondary" data-action="address-group-new">New group</button>',
        ],
        primary:
          '<button class="primary" data-action="address-object-new">New object</button>',
      }) +
      localPanel +
      objectsPanel +
      groupsPanel +
      `<div class="info-panel"><p>Select objects or groups on an application for trusted proxies and the bypass list, or in a policy for block/allow lists. An object carries no allow/block action by itself. Edits apply to every reference within two seconds. Referenced entries cannot be deleted.</p></div>`
    );
  }
  async function handle(action: string | undefined, id: number) {
    if (!action?.startsWith("address-")) return false;
    if (action === "address-local-location") {
      const location = await c.api<{ public_ip: string }>("/geolocation/local");
      c.openEditor(
        "Local network location",
        `<form id="local-location-form"><label class="field">Gateway public IP<input name="public_ip" aria-label="Gateway public IP" value="${esc(location.public_ip)}" placeholder="Your gateway's public IPv4 or IPv6 address"></label><button class="secondary" type="button" data-detect-public-ip>Detect public IP</button><p data-detect-status role="status" aria-live="polite"></p><small>Detection contacts ipify from this Aegis replica. It finds the outbound IP; NAT, a VPN or an outbound proxy can make this differ from your inbound public IP. Review before saving.</small><p>Local objects use this IP's cached country/region for future log/map entries. Original client IPs and observed Geo data remain available; Geo enforcement always uses the actual client IP. Leave empty to clear. Detection fills this field only; settings change when you save.</p><button class="primary" type="submit">Save local location</button></form>`,
      );
      const form = document.querySelector<HTMLFormElement>(
        "#local-location-form",
      )!;
      const detect = form.querySelector<HTMLButtonElement>(
        "[data-detect-public-ip]",
      )!;
      const field = form.querySelector<HTMLInputElement>("[name=public_ip]")!;
      const status = form.querySelector<HTMLElement>("[data-detect-status]")!;
      const save = form.querySelector<HTMLButtonElement>("[type=submit]")!;
      detect.onclick = async () => {
        const previous = field.value;
        detect.disabled = true;
        save.disabled = true;
        status.textContent = "Detecting public IP…";
        try {
          const result = await c.api<{ public_ip: string }>(
            "/geolocation/local/detect",
            "POST",
          );
          if (!form.isConnected) return;
          if (field.value !== previous) {
            status.textContent =
              "Detected " + result.public_ip + ". Your edited value was kept.";
          } else {
            field.value = result.public_ip;
            status.textContent =
              "Detected outbound IP. Review the address, then save to apply.";
          }
        } catch (error) {
          if (form.isConnected) {
            logFailure("Public IP detection", error);
            status.textContent = inlineCopy(
              error,
              "Detection failed. Enter the address manually.",
            );
          }
        } finally {
          if (form.isConnected) {
            detect.disabled = false;
            save.disabled = false;
          }
        }
      };
      c.formHandler("local-location-form", async (f) => {
        await c.api("/geolocation/local", "PUT", {
          public_ip: String(f.get("public_ip") || ""),
        });
        c.closeEditor();
        await c.refresh();
        c.notice(
          "Local location saved. New request logs update within two seconds; existing records retain their location.",
        );
      });
      return true;
    }
    await load();
    const group = action.startsWith("address-group-");
    const path = group ? "/address-groups" : "/address-objects";
    const item = group
      ? inventory.groups.find((g) => g.id === id)
      : inventory.objects.find((o) => o.id === id);
    const deleting = action.endsWith("-delete");
    if (!action.endsWith("-new") && !item)
      throw new UserError("This address entry no longer exists.");
    if (deleting) {
      c.openEditor(
        "Delete " + (group ? "group" : "object"),
        `<p>Delete ${esc(item?.name)}? References must be removed first.</p><form id="address-form"><button class="danger" type="submit">Delete</button></form>`,
      );
      c.formHandler("address-form", async () => {
        await c.api(path + "/" + id, "DELETE");
        c.closeEditor();
        await c.refresh();
        c.notice("Address entry deleted.");
      });
      return true;
    }
    c.openEditor(
      (item ? "Edit " : "New ") + (group ? "address group" : "address object"),
      `<form id="address-form"><label class="field">Name<input name="name" required maxlength="120" value="${esc(item?.name || "")}"></label><label class="field">Description<textarea name="description" maxlength="2000">${esc(item?.description || "")}</textarea></label>${group ? `<fieldset><legend>Member objects</legend>${inventory.objects.map((o) => `<label class="check"><input type="checkbox" name="object_id" value="${o.id}" ${(item as AddressGroup | undefined)?.object_ids?.includes(o.id) ? "checked" : ""}>${esc(o.name)} · ${esc(o.value)}</label>`).join("") || "<p>Create an address object first.</p>"}</fieldset>` : `<label class="field">IP address or subnet<input name="value" required value="${esc((item as AddressObject | undefined)?.value || "")}" placeholder="192.168.10.0/24"></label><small>One value per object. IPv4, IPv6, CIDR, or a subnet such as 192.168.10.0/255.255.255.0. Network addresses are normalized.</small><label class="check"><input type="checkbox" name="is_local" ${(item as AddressObject | undefined)?.is_local ? "checked" : ""}><span>Local network · use the gateway public IP location on maps</span></label><small>Configure Local network location on the Address objects page. Most-specific objects win; equal-prefix objects with mixed local settings remain unmapped. This changes display location only, not protection or trust.</small>`}<div class="form-actions"><button class="primary" type="submit">Save ${group ? "group" : "object"}</button></div></form>`,
    );
    c.formHandler("address-form", async (f) => {
      await c.api(path + (item ? "/" + id : ""), item ? "PUT" : "POST", {
        name: String(f.get("name")),
        description: String(f.get("description")),
        ...(group
          ? { object_ids: f.getAll("object_id").map(Number) }
          : { value: String(f.get("value")), is_local: f.has("is_local") }),
      });
      c.closeEditor();
      await c.refresh();
      c.notice("Address entry saved. References update within two seconds.");
    });
    return true;
  }
  return { load, render, handle };
}
