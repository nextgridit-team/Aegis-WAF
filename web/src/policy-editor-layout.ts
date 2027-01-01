import { modeBadge } from "./status";
type Section = {
  id: string;
  title: string;
  description: string;
  nodes: Node[];
};
export function mountPolicyLayout(form: HTMLFormElement, sections: Section[]) {
  const summary = document.createElement("div");
  summary.className = "policy-live-summary";
  summary.setAttribute("aria-label", "Policy preview");
  summary.innerHTML =
    '<span class="policy-preview-mode" data-preview-mode></span><span data-preview-protection></span><span data-preview-applications></span>';
  const workspace = document.createElement("div");
  workspace.className = "policy-editor-workspace";
  const nav = document.createElement("nav");
  nav.className = "policy-editor-nav";
  nav.setAttribute("aria-label", "Policy sections");
  const body = document.createElement("div");
  body.className = "policy-editor-content";
  const jump = (id: string) => {
    const section = body.querySelector<HTMLElement>(`#policy-section-${id}`)!;
    if (id === "access") {
      const network = form
        .querySelector<HTMLSelectElement>('[name="network_geo_mode"]')
        ?.closest("details");
      if (network) network.open = true;
    }
    section.scrollIntoView({ block: "start", behavior: "instant" });
    section.focus({ preventScroll: true });
    nav.querySelectorAll("button").forEach((button) => {
      button.setAttribute(
        "aria-current",
        String(button.dataset.policyJump === id),
      );
    });
  };
  for (const [i, s] of sections.entries()) {
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.policyJump = s.id;
    button.innerHTML = `<span aria-hidden="true">${String(i + 1).padStart(2, "0")}</span>${s.title}`;
    button.setAttribute("aria-controls", `policy-section-${s.id}`);
    button.setAttribute("aria-current", String(i === 0));
    button.addEventListener("click", () => jump(s.id));
    nav.append(button);
    const section = document.createElement("section");
    section.id = `policy-section-${s.id}`;
    section.className = "policy-editor-section";
    section.tabIndex = -1;
    section.setAttribute("aria-labelledby", `policy-title-${s.id}`);
    section.innerHTML = `<header class="policy-section-heading"><span aria-hidden="true">${String(i + 1).padStart(2, "0")}</span><div><h3 id="policy-title-${s.id}">${s.title}</h3><p>${s.description}</p></div></header>`;
    section.append(...s.nodes);
    body.append(section);
  }
  workspace.append(nav, body);
  const footer = document.createElement("div");
  footer.className = "form-actions";
  footer.innerHTML =
    '<button type="button" class="secondary" data-action="cancel">Cancel</button><span class="policy-save-impact" data-save-applications></span><button type="submit" class="primary" data-label="Save policy">Save policy</button>';
  form.replaceChildren(summary, workspace, footer);
  footer.classList.add("policy-save-bar");
  const draft = document.createElement("small");
  draft.dataset.policyDraft = "";
  draft.textContent = "Changes apply only when you save.";
  footer.prepend(draft);
  const mode = () =>
    String((form.elements.namedItem("mode") as HTMLSelectElement).value);
  const check = (name: string) =>
    (form.elements.namedItem(name) as HTMLInputElement).checked;
  const update = () => {
    const current = mode();
    summary.dataset.mode = current;
    summary.querySelector<HTMLElement>("[data-preview-mode]")!.innerHTML =
      `${modeBadge(current)}<span>${current === "off" ? "policy protection paused" : current === "observe" ? "evaluate and allow" : "honor configured actions"}</span>`;
    const signature = (
      form.elements.namedItem("signature_mode") as HTMLSelectElement
    ).value;
    summary.querySelector<HTMLElement>(
      "[data-preview-protection]",
    )!.textContent =
      current === "off"
        ? "Settings below are kept for later."
        : `Signatures: ${signature}${current === "observe" && signature === "block" ? " (capped to Observe)" : ""} · flood ${check("flood_enabled") ? "on" : "off"} · anti-bot ${check("bot_enabled") ? "on" : "off"}`;
    const count = new Set(
      Array.from(
        form.querySelectorAll<HTMLSelectElement>("[data-assignment-site]"),
      ).map((select) => select.value),
    ).size;
    const applications = `${count} application${count === 1 ? "" : "s"}`;
    summary.querySelector<HTMLElement>(
      "[data-preview-applications]",
    )!.textContent = `${applications} assigned`;
    footer.querySelector<HTMLElement>("[data-save-applications]")!.textContent =
      count === 0 ? "Affects 0 applications" : `Shared by ${applications}`;
  };
  form.addEventListener("input", update);
  form.addEventListener("change", update);
  const observer = new MutationObserver(update);
  observer.observe(form.querySelector("#policy-assignments")!, {
    childList: true,
  });
  const dialog = form.closest("dialog");
  const scrollLife = new AbortController();
  let frame = 0;
  const onScroll = () => {
    if (frame) return;
    frame = requestAnimationFrame(() => {
      frame = 0;
      if (!form.isConnected) {
        scrollLife.abort();
        return;
      }
      let current = sections[0].id;
      const top = dialog ? dialog.getBoundingClientRect().top : 0;
      const atBottom = dialog
        ? dialog.scrollTop + dialog.clientHeight >= dialog.scrollHeight - 4
        : window.scrollY + window.innerHeight >=
          document.documentElement.scrollHeight - 4;
      if (atBottom) current = sections[sections.length - 1].id;
      else
        for (const section of sections) {
          if (
            body
              .querySelector<HTMLElement>(`#policy-section-${section.id}`)!
              .getBoundingClientRect().top <=
            top + 160
          )
            current = section.id;
        }
      nav.querySelectorAll<HTMLButtonElement>("button").forEach((button) =>
        button.setAttribute(
          "aria-current",
          String(button.dataset.policyJump === current),
        ),
      );
    });
  };
  if (dialog) dialog.addEventListener("scroll", onScroll, { passive: true, signal: scrollLife.signal });
  else window.addEventListener("scroll", onScroll, { passive: true, signal: scrollLife.signal });
  const stop = () => {
    observer.disconnect();
    scrollLife.abort();
    if (frame) cancelAnimationFrame(frame);
  };
  if (dialog) dialog.addEventListener("close", stop, { once: true });
  else {
    const removal = new MutationObserver(() => {
      if (!form.isConnected) {
        removal.disconnect();
        stop();
      }
    });
    removal.observe(document.body, { childList: true, subtree: true });
  }
  // Reveal collapsed settings before the browser focuses an invalid control.
  form.addEventListener(
    "invalid",
    (event) => {
      const field = event.target as HTMLElement;
      let parent = field.parentElement;
      while (parent && parent !== form) {
        if (parent instanceof HTMLDetailsElement) parent.open = true;
        if (parent.hidden) parent.hidden = false;
        parent = parent.parentElement;
      }
    },
    true,
  );
  update();
  return { jump, update };
}
