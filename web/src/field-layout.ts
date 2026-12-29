// Shared field layout: the single component for every form field.
//
// An authored field is a label with a caption and its control (inside the
// label, or referenced by `for` next to it) followed by at most one short
// hint. upgradeFields turns that markup into one shared shape:
//
//   div.field-group
//     div.field-head
//       label.field (caption only; contextual help appends its trigger here)
//     input | select | textarea
//     small.field-hint
//
// The help trigger therefore sits beside the caption in normal flow and can
// never cover a control. Controls keep a content-sized width through the
// shared stylesheet. The upgrade is idempotent and runs for every page and
// dialog, including markup inserted later, so new screens use it by writing
// an ordinary label and control.
const FIELD_CONTROL =
  "input:not([type=checkbox]):not([type=radio]):not([type=hidden]), select, textarea";
const SKIP_LABEL =
  ".field-head, .field-group, .context-help-field-host, .policy-mode-options";

type FieldUpgrade = {
  usedIds: Set<string>;
  documentIds: Set<string>;
};

/** Returns the shared field container that owns a control. */
export function fieldGroupFor(control: Element): HTMLElement {
  const group = control.closest<HTMLElement>(".field-group");
  if (group) return group;
  const label = control.closest<HTMLElement>("label");
  if (!label) return control.parentElement as HTMLElement;
  return label.closest<HTMLElement>(".context-help-field-host") ?? label;
}

function controlFor(label: HTMLLabelElement): HTMLElement | null {
  const inside = label.querySelector<HTMLElement>(FIELD_CONTROL);
  if (inside) return inside;
  const id = label.getAttribute("for");
  if (!id) return null;
  const next = label.nextElementSibling;
  if (
    next instanceof HTMLElement &&
    next.id === id &&
    next.matches(FIELD_CONTROL) &&
    !next.closest(SKIP_LABEL)
  )
    return next;
  return null;
}

function uniqueId(control: HTMLElement, state: FieldUpgrade): string {
  const source =
    control.getAttribute("name") || control.id || control.tagName.toLowerCase();
  const base =
    "field-" +
    source
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "");
  let id = base;
  let suffix = 1;
  while (state.usedIds.has(id) || state.documentIds.has(id)) {
    suffix += 1;
    id = `${base}-${suffix}`;
  }
  state.usedIds.add(id);
  return id;
}

function takeHints(
  label: HTMLLabelElement,
  control: HTMLElement,
): HTMLElement[] {
  const hints: HTMLElement[] = [];
  for (const child of Array.from(label.children))
    if (child.tagName === "SMALL") hints.push(child as HTMLElement);
  const anchor = control.parentElement === label ? label : control;
  let next = anchor.nextElementSibling;
  while (next instanceof HTMLElement && next.tagName === "SMALL") {
    hints.push(next);
    next = next.nextElementSibling;
  }
  return hints;
}

function moveFieldAttributes(label: HTMLLabelElement, group: HTMLElement) {
  for (const attribute of Array.from(label.attributes)) {
    if (!attribute.name.startsWith("data-")) continue;
    group.setAttribute(attribute.name, attribute.value);
    label.removeAttribute(attribute.name);
  }
  for (const name of Array.from(label.classList))
    if (name !== "field") {
      group.classList.add(name);
      label.classList.remove(name);
    }
  label.classList.add("field");
}

function isPlainHint(element: HTMLElement): boolean {
  if (element.id || element.hidden || element.hasAttribute("role"))
    return false;
  return !Array.from(element.attributes).some(
    (attribute) =>
      attribute.name.startsWith("data-") || attribute.name.startsWith("aria-"),
  );
}

function moveHints(hints: HTMLElement[], group: HTMLElement): void {
  let primary: HTMLElement | null = null;
  for (const hint of hints) {
    if (!isPlainHint(hint)) {
      hint.classList.add("field-note");
      continue;
    }
    if (!primary) {
      primary = hint;
      hint.classList.add("field-hint");
      continue;
    }
    primary.innerHTML = `${primary.innerHTML.trim()} ${hint.innerHTML.trim()}`;
    hint.remove();
  }
  for (const hint of hints) if (hint.isConnected) group.append(hint);
}

function upgradeLabel(
  label: HTMLLabelElement,
  state: FieldUpgrade,
): HTMLElement | null {
  if (
    label.closest(SKIP_LABEL) ||
    label.classList.contains("check") ||
    label.querySelector("input[type=checkbox], input[type=radio]")
  )
    return null;
  const control = controlFor(label);
  if (!control) return null;
  const hints = takeHints(label, control);
  // Moving the label or control in the document drops focus to the body, so a
  // control a dialog focused as it opened (or a keyed step just focused) is
  // put back after the upgrade.
  const owner = label.ownerDocument;
  const active = owner.activeElement;
  const focused =
    active instanceof HTMLElement &&
    (active === control || label.contains(active))
      ? active
      : null;
  const group = document.createElement("div");
  group.className = "field-group";
  const head = document.createElement("div");
  head.className = "field-head";
  moveFieldAttributes(label, group);
  if (label.hidden) {
    group.hidden = true;
    label.hidden = false;
  }
  label.replaceWith(group);
  head.append(label);
  group.append(head);
  if (!control.id) control.id = uniqueId(control, state);
  else state.usedIds.add(control.id);
  label.htmlFor = control.id;
  group.append(control);
  moveHints(hints, group);
  if (
    focused?.isConnected &&
    (!owner.activeElement || owner.activeElement === owner.body)
  )
    focused.focus({ preventScroll: true });
  return group;
}

function addIds(root: ParentNode, state: FieldUpgrade) {
  root.querySelectorAll("[id]").forEach((el) => state.documentIds.add(el.id));
}

/** Upgrades every authored field under a root (element, fragment or document). */
export function upgradeFields(root: ParentNode, state?: FieldUpgrade): void {
  const current = state ?? {
    usedIds: new Set<string>(),
    documentIds: new Set<string>(),
  };
  if (!state) {
    addIds(root, current);
    if (root.ownerDocument) addIds(root.ownerDocument, current);
  }
  const labels = Array.from(root.querySelectorAll<HTMLLabelElement>("label"));
  if (root instanceof HTMLElement && root.tagName === "LABEL")
    labels.unshift(root as HTMLLabelElement);
  for (const label of labels) upgradeLabel(label, current);
}

/** Installs the shared field layout for the current page and everything mounted later. */
export function installFieldLayout(root: HTMLElement): void {
  upgradeFields(root);
  const observer = new MutationObserver((records) => {
    const state: FieldUpgrade = {
      usedIds: new Set<string>(),
      documentIds: new Set<string>(),
    };
    if (root.ownerDocument) addIds(root.ownerDocument, state);
    for (const record of records) {
      for (const node of record.addedNodes) {
        if (!(node instanceof Element) || !node.isConnected) continue;
        if (node.closest(".context-help-popover")) continue;
        upgradeFields(node, state);
      }
    }
  });
  observer.observe(root, { childList: true, subtree: true });
}
