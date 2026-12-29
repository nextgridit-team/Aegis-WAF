import type { Account } from "./types";
export const esc = (v: unknown) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ]!,
  );
export const date = (v: string | null) =>
  v
    ? new Date(v).toLocaleDateString(undefined, {
        year: "numeric",
        month: "short",
        day: "numeric",
      })
    : "Not issued yet";
export const dateTime = (v: string) => new Date(v).toLocaleString();
export const icons: Record<string, string> = {
  shield: "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9 12l2 2 4-4",
  certificate:
    "M7 3h10l3 3v9h-4M7 3 4 6v9h4 M8 9h8 M8 6h5 M12 13l2 1 2 1-1 2v4l-3-2-3 2v-4l-1-2 2-1Z",
  globe:
    "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18Z",
  activity: "M3 12h4l3-8 4 16 3-8h4",
  dashboard: "M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z",
  layers: "M12 3 4 7l8 4 8-4-8-4ZM4 12l8 4 8-4M4 17l8 4 8-4",
  lock: "M5 11h14v9H5zM8 11V8a4 4 0 0 1 8 0v3",
  pin: "M12 21c4-4 7-7.4 7-11a7 7 0 1 0-14 0c0 3.6 3 7 7 11ZM12 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z",
  list: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
  book: "M5 4h11l3 3v13H5zM16 4v3h3M8 11h8M8 15h6",
  agent: "M8 8h8v8H8zM10 3v5M14 3v5M10 16v5M14 16v5M3 10h5M3 14h5M16 10h5M16 14h5",
  history: "M4 12a8 8 0 1 0 2.4-5.7M4 5v4h4M12 8v4l3 2",
  bell: "M6 16v-5a6 6 0 0 1 12 0v5l2 2H4l2-2ZM10 20a2 2 0 0 0 4 0",
  settings: "M4 6h8M16 6h4M4 12h4M12 12h8M4 18h10M18 18h2M12 4v4M8 10v4M14 16v4",
  user: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM4 21a8 8 0 0 1 16 0",
  building: "M4 21V8l8-4 8 4v13M4 21h16M9 21v-6h6v6",
  key: "M14 7a4 4 0 1 1 0 6l-6 6H4v-4l6-6a4 4 0 0 1 4-2Z",
  plus: "M12 5v14M5 12h14",
  arrow: "M5 12h14m-5-5 5 5-5 5",
  close: "m6 6 12 12M6 18 18 6",
  check: "m5 12 4 4L19 6",
  clock: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM12 7v5l3 2",
  upload: "M12 16V3m-5 5 5-5 5 5M4 15v6h16v-6",
  refresh: "M20 7v5h-5M4 17v-5h5M6 6a8 8 0 0 1 13 3M5 15a8 8 0 0 0 13 3",
  logout: "M9 4H4v16h5M10 12h11m-4-4 4 4-4 4",
  cloud:
    "M7 18a4 4 0 0 1 0-8 5 5 0 0 1 9.6-1.4A4 4 0 1 1 17 18H7Z",
  menu: "M4 7h16M4 12h16M4 17h16",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
  moon: "M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z",
};
export const icon = (name: string) =>
  `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[name] || icons.shield}"/></svg>`;
export const button = (
  action: string,
  label: string,
  style = "primary",
  id?: number,
) =>
  `<button type="button" class="${style}" data-action="${action}" ${id ? `data-id="${id}"` : ""}>${label}</button>`;
export const badge = (label: string, tone = "neutral") =>
  `<span class="badge ${tone}"><span class="badge-dot"></span>${esc(label)}</span>`;
export const helpLink = (topic: string) =>
  `<a href="/help.html#${esc(topic)}" target="_blank" rel="noopener noreferrer">Details</a>`;
export const helper = (text: string, topic?: string) =>
  `<small class="field-help">${esc(text)}${topic ? ` ${helpLink(topic)}` : ""}</small>`;
export const field = (
  name: string,
  label: string,
  value = "",
  type = "text",
  extra = "",
) =>
  `<label class="field">${label}<input name="${name}" type="${type}" value="${esc(value)}" ${extra}></label>`;
export const check = (name: string, label: string, checked = false, extra = "") =>
  `<label class="check"><input type="checkbox" name="${name}" ${checked ? "checked" : ""} ${extra}><span>${label}</span></label>`;
export const actions = (label: string) =>
  `<div class="form-actions">${button("cancel", "Cancel", "secondary")}<button type="submit" class="primary" data-label="${label}">${label}${icon("arrow")}</button></div>`;
export const names = (v: FormDataEntryValue | null) =>
  String(v || "")
    .split(/[\s,]+/)
    .filter(Boolean);
export const authority = (a: Account) =>
  a.directory.includes("acme-staging-v02.api.letsencrypt.org")
    ? "Let’s Encrypt · staging"
    : a.directory.includes("acme-v02.api.letsencrypt.org")
      ? "Let’s Encrypt · production"
      : new URL(a.directory).host;
export type TableOptions = {
  className?: string;
  // Extra attributes for the scrollable wrapper, such as data-context-help-ignore.
  attributes?: string;
};

export type Column = string | { label: string; align?: "right" };
export type TableAction = {
  label: string;
  action?: string;
  id?: string | number;
  href?: string;
  attrs?: Record<string, string | undefined>;
  danger?: boolean;
  visible?: boolean;
};
export type TableRow = {
  cells: string[];
  actions?: TableAction[];
  open?: { action: string; id?: string | number };
};
export type TableRowInput = string[] | TableRow;

// A request's method and bounded path class: the path is shortened with an
// ellipsis when it is long, keeping the full value in the title attribute.
export const requestCell = (method: string, pathClass?: string) => {
  const path = pathClass || "";
  return `<span class="request-method">${esc(method)}</span>${
    path
      ? ` <span class="mono request-path" title="${esc(path)}">${esc(path)}</span>`
      : ""
  }`;
};

const attribute = (name: string, value: string) =>
  `${name}="${esc(value)}"`;

function actionMarkup(action: TableAction) {
  const parts = [
    "<button",
    `type="button"`,
    `role="menuitem"`,
    `class="row-menu-item${action.danger ? " danger" : ""}"`,
  ];
  if (action.action) parts.push(attribute("data-action", action.action));
  if (action.id !== undefined)
    parts.push(attribute("data-id", String(action.id)));
  if (action.attrs)
    for (const [name, value] of Object.entries(action.attrs))
      if (value !== undefined && /^[a-z0-9-]+$/.test(name))
        parts.push(attribute(name, value));
  parts.push(`>${esc(action.label)}</button>`);
  return parts.join(" ");
}

function visibleActionMarkup(action: TableAction) {
  if (action.href) {
    return `<a class="subtle compact row-action" href="${esc(action.href)}">${esc(action.label)}</a>`;
  }
  const parts = [
    "<button",
    `type="button"`,
    `class="subtle compact row-action"`,
  ];
  if (action.action) parts.push(attribute("data-action", action.action));
  if (action.id !== undefined)
    parts.push(attribute("data-id", String(action.id)));
  if (action.attrs)
    for (const [name, value] of Object.entries(action.attrs))
      if (value !== undefined && /^[a-z0-9-]+$/.test(name))
        parts.push(attribute(name, value));
  parts.push(`>${esc(action.label)}</button>`);
  return parts.join(" ");
}

function actionsCell(actions: TableAction[] | undefined) {
  const list = actions || [];
  // At most one visible action; destructive actions always stay in the menu.
  const visible = list.find((action) => action.visible && !action.danger);
  const menu = list.filter((action) => action !== visible);
  const parts: string[] = [];
  if (visible) parts.push(visibleActionMarkup(visible));
  if (menu.length) {
    parts.push(
      `<button type="button" class="icon-button row-menu-toggle" data-row-menu aria-haspopup="menu" aria-expanded="false" aria-label="More actions" title="More actions">${icon("more")}</button><div class="row-menu" role="menu" hidden>${menu.map(actionMarkup).join("")}</div>`,
    );
  }
  return `<td class="table-actions"><div class="row-action-group">${parts.join("")}</div></td>`;
}

function cellMarkup(cell: string, align?: "right") {
  return `<td${align === "right" ? ' class="num"' : ""}>${cell}</td>`;
}

export function table(
  headers: Column[],
  rows: TableRowInput[],
  label: string,
  options: TableOptions = {},
) {
  const hasActions = rows.some(
    (row) => !Array.isArray(row) && row.actions !== undefined,
  );
  const columns = headers.map((header) =>
    typeof header === "string"
      ? { label: header, align: undefined as "right" | undefined }
      : { label: header.label, align: header.align },
  );
  const head = columns
    .map((column, index) => {
      const classes: string[] = [];
      if (column.align === "right") classes.push("num");
      if (hasActions && index === columns.length - 1)
        classes.push("table-actions");
      const cls = classes.length ? ` class="${classes.join(" ")}"` : "";
      return `<th scope="col"${cls}>${column.label}</th>`;
    })
    .join("");
  const body = rows
    .map((input) => {
      if (Array.isArray(input)) {
        return `<tr>${input
          .map((cell, index) => cellMarkup(cell, columns[index]?.align))
          .join("")}</tr>`;
      }
      const open = input.open
        ? ` class="row-open" tabindex="0"${input.open.action ? attribute("data-action", input.open.action) : ""}${input.open.id !== undefined ? attribute("data-id", String(input.open.id)) : ""}`
        : "";
      const cells = input.cells
        .map((cell, index) => cellMarkup(cell, columns[index]?.align))
        .join("");
      return `<tr${open}>${cells}${
        hasActions ? actionsCell(input.actions) : ""
      }</tr>`;
    })
    .join("");
  const wrapClass = options.className
    ? `table-wrap ${esc(options.className)}`
    : "table-wrap";
  const wrapAttributes = options.attributes ? " " + options.attributes : "";
  return `<div class="table-shell"><div class="${wrapClass}" tabindex="0" role="region" aria-label="${esc(label)}"${wrapAttributes}><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div><span class="table-scroll-cue" aria-hidden="true" hidden>Scroll sideways →</span></div>`;
}
