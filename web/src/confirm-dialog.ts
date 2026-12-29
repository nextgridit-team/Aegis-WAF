import { esc, icon } from "./ui";

export type DialogChoice = {
  value: string;
  label: string;
  tone?: "primary" | "secondary" | "danger";
};

export type DialogOptions = {
  title: string;
  body: string;
  choices: DialogChoice[];
  cancelLabel?: string;
  initialFocus?: number;
};

export type ConfirmOptions = {
  title: string;
  body: string;
  action: string;
  tone?: "primary" | "danger";
};

function dialogMarkup(
  titleID: string,
  bodyID: string,
  options: DialogOptions,
  choices: string,
): string {
  return (
    `<div class="dialog-heading"><div><h2 id="${titleID}">${esc(options.title)}</h2></div><button type="button" class="icon-button" data-confirm-dismiss aria-label="Close dialog">${icon("close")}</button></div>` +
    `<div class="dialog-body"><div id="${bodyID}" class="confirm-body">${options.body}</div><div class="form-actions"><button type="button" class="secondary" data-confirm-dismiss>${esc(options.cancelLabel || "Cancel")}</button>${choices}</div></div>`
  );
}

let dialogSequence = 0;

// chooseDialog opens a styled modal in the top layer, labelled by its title,
// and resolves to the chosen value or null when dismissed. Focus moves to the
// initial choice (or Cancel), stays inside the modal, and returns to the
// control that opened it when the dialog closes.
export function chooseDialog(options: DialogOptions): Promise<string | null> {
  const dialog = document.createElement("dialog");
  dialog.className = "confirm-dialog";
  const titleID = `confirm-title-${++dialogSequence}`;
  const bodyID = `confirm-body-${dialogSequence}`;
  dialog.setAttribute("aria-labelledby", titleID);
  dialog.setAttribute("aria-describedby", bodyID);
  const choices = options.choices
    .map(
      (choice, index) =>
        `<button type="button" class="${choice.tone || "secondary"}" data-confirm-choice="${index}">${esc(choice.label)}</button>`,
    )
    .join("");
  dialog.innerHTML = dialogMarkup(titleID, bodyID, options, choices);
  const previous =
    document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;
  return new Promise((resolve) => {
    let settled = false;
    let behind: HTMLDialogElement[] = [];
    const settle = (value: string | null) => {
      if (settled) return;
      settled = true;
      for (const open of behind) open.classList.remove("dialog-behind");
      dialog.close();
      dialog.remove();
      resolve(value);
      if (previous) {
        window.setTimeout(() => {
          if (previous.isConnected) previous.focus({ preventScroll: true });
        }, 0);
      }
    };
    dialog.addEventListener("click", (event) => {
      const button = (event.target as HTMLElement).closest("button");
      if (!button || !dialog.contains(button)) return;
      if (button.hasAttribute("data-confirm-dismiss")) {
        settle(null);
        return;
      }
      const choice = options.choices[Number(button.dataset.confirmChoice)];
      if (choice) settle(choice.value);
    });
    dialog.addEventListener("cancel", (event) => {
      event.preventDefault();
      settle(null);
    });
    document.body.append(dialog);
    behind = Array.from(
      document.querySelectorAll<HTMLDialogElement>("dialog[open]"),
    ).filter((open) => open !== dialog);
    for (const open of behind) open.classList.add("dialog-behind");
    dialog.showModal();
    const focus =
      options.initialFocus !== undefined
        ? dialog.querySelector<HTMLElement>(
            `[data-confirm-choice="${options.initialFocus}"]`,
          )
        : dialog.querySelector<HTMLElement>(
            "[data-confirm-dismiss]:not(.icon-button)",
          );
    focus?.focus();
  });
}

// confirmDialog asks one question with a single action button that names what
// happens. Focus starts on Cancel so Enter never runs the action, Escape
// cancels, and it resolves true only when the action is chosen.
export function confirmDialog(options: ConfirmOptions): Promise<boolean> {
  return chooseDialog({
    title: options.title,
    body: options.body,
    choices: [
      {
        value: "confirmed",
        label: options.action,
        tone: options.tone || "danger",
      },
    ],
  }).then((choice) => choice === "confirmed");
}
