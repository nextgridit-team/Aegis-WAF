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
