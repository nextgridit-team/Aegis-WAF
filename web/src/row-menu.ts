/* Row action menus and row-open keyboard handling for shared tables.
   Menus are fixed-position panels so a scrolling table cannot clip them. */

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
    toggle.setAttribute("aria-expanded", "false");
    const menu = toggle.nextElementSibling as HTMLElement | null;
    if (menu) menu.hidden = true;
    return;
  }
  openMenu(toggle);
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
    closeMenus();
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
        closeMenus();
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
  window.addEventListener("resize", () => closeMenus());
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
