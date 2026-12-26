// Small DOM helpers shared by the Live page modules.

export function quoteAttr(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

// swapHtml replaces markup only when it changed and keeps keyboard focus when
// the focused element lives inside the container and can be found by id.
export function swapHtml(element: HTMLElement, html: string): void {
  const cached = element as HTMLElement & { _liveHtml?: string };
  if (cached._liveHtml === html) return;
  const active = document.activeElement as HTMLElement | null;
  const focusId =
    active && element.contains(active) ? active.id : "";
  element.innerHTML = html;
  cached._liveHtml = html;
  if (focusId) {
    const next = element.querySelector<HTMLElement>("#" + CSS.escape(focusId));
    if (next) next.focus({ preventScroll: true });
  }
}

export function setText(element: Element | null, text: string): void {
  if (element && element.textContent !== text) element.textContent = text;
}
