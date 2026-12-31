/* Row action menus and row-open keyboard handling for shared tables.
   Menus are fixed-position panels so a scrolling table cannot clip them. */

/* Moves whenever the visitor closes a row menu, so a repaint started before
   that dismissal does not reopen the menu over the visitor's input. */
let dismissGeneration = 0;

function closeMenus(except?: HTMLElement) {
  document
    .querySelectorAll<HTMLElement>("[data-row-menu][aria-expanded='true']")
    .forEach((toggle) => {
      const menu = toggle.nextElementSibling as HTMLElement | null;
      if (except && toggle === except) return;
      toggle.setAttribute("aria-expanded", "false");
      if (menu) menu.hidden = true;
    });
}

function dismissMenus() {
  dismissGeneration += 1;
  closeMenus();
}

function positionMenu(toggle: HTMLElement, menu: HTMLElement) {
  const rect = toggle.getBoundingClientRect();
  const size = menu.getBoundingClientRect();
  let top = rect.bottom + 4;
  if (top + size.height > window.innerHeight - 8)
    top = Math.max(8, rect.top - size.height - 4);
  const left = Math.max(
    8,
    Math.min(rect.right - size.width, window.innerWidth - size.width - 8),
  );
  menu.style.top = `${Math.round(top)}px`;
  menu.style.left = `${Math.round(left)}px`;
}

function openMenu(toggle: HTMLButtonElement) {
  const menu = toggle.nextElementSibling as HTMLElement | null;
  if (!menu) return;
  closeMenus(toggle);
  menu.hidden = false;
  menu.style.position = "fixed";
  toggle.setAttribute("aria-expanded", "true");
  positionMenu(toggle, menu);
}

function toggleMenu(toggle: HTMLButtonElement) {
  if (toggle.getAttribute("aria-expanded") === "true") {
    dismissGeneration += 1;
    toggle.setAttribute("aria-expanded", "false");
    const menu = toggle.nextElementSibling as HTMLElement | null;
    if (menu) menu.hidden = true;
    return;
  }
  openMenu(toggle);
}

/** Open row menu state enough to reopen the same menu on its row after a repaint. */
export type RowMenuSnapshot = {
  items: { action: string; id: string; label: string }[];
  row: string;
  focus: "toggle" | { item: number } | null;
  dismissGeneration: number;
};

function menuItems(toggle: HTMLElement): HTMLElement[] {
  const menu = toggle.nextElementSibling;
  if (!(menu instanceof HTMLElement) || !menu.classList.contains("row-menu"))
    return [];
  return Array.from(menu.querySelectorAll<HTMLElement>(".row-menu-item"));
}

function itemKey(item: HTMLElement) {
  return {
    action: item.dataset.action ?? "",
    id: item.dataset.id ?? "",
    label: (item.textContent ?? "").trim(),
  };
}

function rowText(toggle: HTMLElement): string {
  const row = toggle.closest("tr");
  return row ? (row.innerText || "").replace(/\s+/g, " ").trim() : "";
}

function matchesItems(toggle: HTMLElement, items: RowMenuSnapshot["items"]) {
  const current = menuItems(toggle);
  if (current.length !== items.length) return false;
  return current.every((item, index) => {
    const key = itemKey(item);
    return (
      key.action === items[index].action &&
      key.id === items[index].id &&
      key.label === items[index].label
    );
  });
}

/** Captures an open row menu and its focus so a repaint can reopen it on the same row. */
export function captureRowMenu(
  scope: ParentNode = document,
): RowMenuSnapshot | null {
  const toggle = scope.querySelector<HTMLElement>(
    "[data-row-menu][aria-expanded='true']",
  );
  if (!toggle) return null;
  const elements = menuItems(toggle);
  if (!elements.length) return null;
  const active = document.activeElement;
  let focus: RowMenuSnapshot["focus"] = null;
  if (active === toggle) focus = "toggle";
  else if (active instanceof HTMLElement) {
    const index = elements.indexOf(active);
    if (index >= 0) focus = { item: index };
  }
  return {
    items: elements.map(itemKey),
    row: rowText(toggle),
    focus,
    dismissGeneration,
  };
}

/** True when the toggle's own box intersects the viewport. */
function anchorOnScreen(toggle: HTMLElement) {
  const rect = toggle.getBoundingClientRect();
  return (
    rect.width > 0 &&
    rect.height > 0 &&
    rect.right > 0 &&
    rect.left < window.innerWidth &&
    rect.bottom > 0 &&
    rect.top < window.innerHeight
  );
}

/** Reopens the captured row menu and restores its focus when its row is still shown. */
export function restoreRowMenu(
  snapshot: RowMenuSnapshot | null,
  scope: ParentNode = document,
): void {
  if (!snapshot) return;
  if (snapshot.dismissGeneration !== dismissGeneration) return;
  const matches = Array.from(
    scope.querySelectorAll<HTMLElement>("[data-row-menu]"),
  ).filter((toggle) => matchesItems(toggle, snapshot.items));
  const toggle =
    matches.find((candidate) => rowText(candidate) === snapshot.row) ??
    matches[0];
  if (!toggle) return;
  // A repaint puts a sideways-scrolled table back where the visitor had it,
  // so a toggle that still lands off-screen belongs to a row they cannot see
  // or tap. A menu with no visible trigger would sit over rows it does not act
  // on, so leave it closed instead.
  if (!anchorOnScreen(toggle)) return;
  openMenu(toggle as HTMLButtonElement);
  if (snapshot.focus === "toggle") {
    toggle.focus({ preventScroll: true });
  } else if (snapshot.focus) {
    menuItems(toggle)[snapshot.focus.item]?.focus({ preventScroll: true });
  }
}

function moveMenuFocus(event: KeyboardEvent, item: HTMLElement) {
  const menu = item.closest<HTMLElement>(".row-menu");
  if (!menu) return;
  const items = Array.from(
    menu.querySelectorAll<HTMLElement>(".row-menu-item:not([disabled])"),
  );
  const index = items.indexOf(item);
  if (index < 0 || !items.length) return;
  let next = index;
  if (event.key === "ArrowDown") next = (index + 1) % items.length;
  else if (event.key === "ArrowUp")
    next = (index - 1 + items.length) % items.length;
  else if (event.key === "Home") next = 0;
  else if (event.key === "End") next = items.length - 1;
  else return;
  event.preventDefault();
  items[next].focus();
}

function isRowOpenTarget(target: HTMLElement) {
  return !target.closest("button,a,input,select,textarea,summary,[role=menuitem]");
}

export function installRowMenus() {
  document.addEventListener("click", (event) => {
    const target = event.target as HTMLElement | null;
    if (!target) return;
    const toggle = target.closest<HTMLButtonElement>("[data-row-menu]");
    if (toggle) {
      toggleMenu(toggle);
      return;
    }
    // A menu action that opens the in-system confirm dialog keeps its menu
    // open, so focus can return to the item that opened the dialog. A click on
    // a dialog button has already detached that button by the time it reaches
    // the document, and closing the menu is left to the action's own render.
    if (
      target.closest(".row-menu-item") &&
      document.querySelector("dialog.confirm-dialog[open]")
    )
      return;
    if (!target.isConnected) return;
    dismissMenus();
  });
  document.addEventListener("keydown", (event) => {
    const target = event.target as HTMLElement | null;
    if (!target) return;
    if (event.key === "Escape") {
      if (target.closest("dialog[open]")) return; // Let the modal close itself.
      const open = document.querySelector<HTMLElement>(
        "[data-row-menu][aria-expanded='true']",
      );
      if (open) {
        event.preventDefault();
        dismissMenus();
        open.focus();
      }
      return;
    }
    const item = target.closest<HTMLElement>(".row-menu-item");
    if (item) {
      moveMenuFocus(event, item);
      return;
    }
    const toggle = target.closest<HTMLButtonElement>("[data-row-menu]");
    if (toggle && event.key === "ArrowDown") {
      event.preventDefault();
      if (toggle.getAttribute("aria-expanded") !== "true") openMenu(toggle);
      toggle.nextElementSibling
        ?.querySelector<HTMLElement>(".row-menu-item")
        ?.focus();
      return;
    }
    const row = target.closest<HTMLElement>("tr[data-action]");
    if (row && isRowOpenTarget(target)) {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        row.click();
      }
    }
  });
  window.addEventListener("resize", () => dismissMenus());
  document.addEventListener(
    "scroll",
    () => {
      document
        .querySelectorAll<HTMLElement>("[data-row-menu][aria-expanded='true']")
        .forEach((toggle) => {
          const menu = toggle.nextElementSibling as HTMLElement | null;
          if (menu && !menu.hidden) positionMenu(toggle, menu);
        });
    },
    true,
  );
}
