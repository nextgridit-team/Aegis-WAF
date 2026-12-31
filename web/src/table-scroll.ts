/* Horizontal scroll offset of each shared table frame, keyed by its label and
   order so a repaint puts the visitor back on the column they were reading. */
export type TableScrollSnapshot = { key: string; left: number }[];

function wrapKey(wrap: HTMLElement, counts: Map<string, number>): string {
  const label = wrap.getAttribute("aria-label") || "table";
  const seen = counts.get(label) ?? 0;
  counts.set(label, seen + 1);
  return `${label}#${seen}`;
}

/** Captures the sideways scroll offset of every table frame scrolled away from its start. */
export function captureTableScroll(
  scope: ParentNode = document,
): TableScrollSnapshot {
  const counts = new Map<string, number>();
  const saved: TableScrollSnapshot = [];
  scope.querySelectorAll<HTMLElement>(".table-wrap").forEach((wrap) => {
    const key = wrapKey(wrap, counts);
    if (wrap.scrollLeft > 0) saved.push({ key, left: wrap.scrollLeft });
  });
  return saved;
}

/** Restores each table frame's sideways scroll after a repaint so its rows stay where they were. */
export function restoreTableScroll(
  snapshot: TableScrollSnapshot,
  scope: ParentNode = document,
): void {
  if (!snapshot.length) return;
  const saved = new Map(snapshot.map((entry) => [entry.key, entry.left]));
  const counts = new Map<string, number>();
  scope.querySelectorAll<HTMLElement>(".table-wrap").forEach((wrap) => {
    const left = saved.get(wrapKey(wrap, counts));
    if (left !== undefined) wrap.scrollLeft = left;
  });
}

/* Show a scroll cue when a shared table is wider than its frame. */
function updateCue(shell: HTMLElement) {
  const wrap = shell.querySelector<HTMLElement>(".table-wrap");
  const cue = shell.querySelector<HTMLElement>(".table-scroll-cue");
  if (!wrap || !cue) return;
  const hidden = wrap.scrollWidth <= wrap.clientWidth + 1;
  if (cue.hidden !== hidden) cue.hidden = hidden;
}

export function installTableScrollCues() {
  const observed = new WeakSet<HTMLElement>();
  const observer =
    typeof ResizeObserver === "undefined"
      ? null
      : new ResizeObserver((entries) => {
          for (const entry of entries) {
            const shell = (entry.target as HTMLElement).closest<HTMLElement>(
              ".table-shell",
            );
            if (shell) updateCue(shell);
          }
        });
  const scan = () => {
    document.querySelectorAll<HTMLElement>(".table-shell").forEach((shell) => {
      updateCue(shell);
      const wrap = shell.querySelector<HTMLElement>(".table-wrap");
      if (observer && wrap && !observed.has(wrap)) {
        observed.add(wrap);
        observer.observe(wrap);
      }
    });
  };
  scan();
  window.addEventListener("resize", scan);
  if (typeof MutationObserver !== "undefined") {
    new MutationObserver(scan).observe(document.body, {
      childList: true,
      subtree: true,
    });
  }
}
