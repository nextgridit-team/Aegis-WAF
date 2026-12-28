import { APIError, GatewayUnavailableError } from "./api-error";
import { esc } from "./ui";

// Failure classes the console renders differently:
//   gateway  - the gateway could not be reached or answered with 5xx.
//   data     - the gateway answered but refused one section's request.
//   internal - the dashboard itself failed while loading or drawing a section.
export type FailureKind = "gateway" | "data" | "internal";

// A deliberate, operator-facing refusal raised by dashboard code. Its message
// is written as UI copy and is safe to show; unexpected business errors are
// treated as internal faults and logged instead.
export class UserError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UserError";
  }
}

export function isSessionEnded(error: unknown): boolean {
  return error instanceof APIError && error.status === 401;
}

export function classifyFailure(error: unknown): FailureKind {
  if (error instanceof GatewayUnavailableError) return "gateway";
  if (error instanceof APIError)
    return error.status >= 500 ? "gateway" : "data";
  if (error instanceof UserError) return "data";
  return "internal";
}

export function logFailure(context: string, error: unknown): void {
  // Details stay in the browser console for debugging; the operator sees the
  // fixed copy in sectionFailure()/noticeText() below.
  console.error(`${context} failed`, error);
}

const titles: Record<FailureKind, string> = {
  gateway: "Gateway unreachable",
  data: "Section unavailable",
  internal: "Section could not be displayed",
};

const details: Record<FailureKind, string> = {
  gateway:
    "This section could not load because the gateway did not answer. Check the connection and try again.",
  data: "The gateway returned an error for this section. Other sections keep working.",
  internal:
    "Something went wrong while displaying this section. Other sections keep working.",
};

export function failureTitle(kind: FailureKind): string {
  return titles[kind];
}

export function failureDetail(kind: FailureKind): string {
  return details[kind];
}

// Copy for the sign-in screen before the workspace loads: there are no
// sections yet, so the section wording above does not apply.
const signInTitles: Record<FailureKind, string> = {
  gateway: "Gateway unavailable",
  data: "Sign-in unavailable",
  internal: "Sign-in unavailable",
};

const signInDetails: Record<FailureKind, string> = {
  gateway:
    "The gateway could not be reached. Check that it is running, then try again.",
  data: "The gateway refused the sign-in request. Try again.",
  internal: "Something went wrong while loading sign-in. Try again.",
};

export function signInTitle(kind: FailureKind): string {
  return signInTitles[kind];
}

export function signInDetail(kind: FailureKind): string {
  return signInDetails[kind];
}

// A message safe to show the operator: a dashboard-authored UserError, an API
// refusal, or a server sentence Aegis marked as written for the operator. A
// proxy page or an internal failure returns null so callers use fixed copy.
function operatorMessage(error: unknown): string | null {
  if (error instanceof UserError) return error.message;
  if (
    error instanceof APIError &&
    (error.status < 500 || error.operatorMessage)
  )
    return error.message;
  return null;
}

// The message shown in the notice area for an action or form failure. API
// error text comes from the management API as an operator sentence; anything
// else is replaced with fixed copy and logged instead.
export function noticeText(error: unknown): string {
  const message = operatorMessage(error);
  if (message !== null) return message;
  if (classifyFailure(error) === "gateway")
    return "The gateway could not be reached. Check that it is running and try again.";
  return "Something went wrong. Please try again.";
}

// Copy for a local control (a form-side status line) after a failed request.
export function inlineCopy(error: unknown, fallback: string): string {
  const message = operatorMessage(error);
  if (message !== null) return message;
  if (classifyFailure(error) === "gateway")
    return "The gateway could not be reached. Try again.";
  return fallback;
}

export type SectionResult<T> =
  | { ok: true; value: T }
  | { ok: false; kind: FailureKind };

// Load one section's data without letting its failure take down the page.
// Session expiry (401) is rethrown so the shell can return to sign-in.
export async function loadSection<T>(
  label: string,
  load: () => Promise<T>,
): Promise<SectionResult<T>> {
  try {
    return { ok: true, value: await load() };
  } catch (error) {
    if (isSessionEnded(error)) throw error;
    const kind = classifyFailure(error);
    logFailure(`Section "${label}"`, error);
    return { ok: false, kind };
  }
}

// Load a list section and treat a non-array answer as an internal fault, so a
// malformed successful response cannot break the rest of the page.
export async function loadArray<T>(
  label: string,
  load: () => Promise<T[]>,
): Promise<SectionResult<T[]>> {
  const result = await loadSection(label, load);
  if (!result.ok) return result;
  if (!Array.isArray(result.value)) {
    logFailure(`Section "${label}" shape`, new Error("Expected a list"));
    return { ok: false, kind: "internal" };
  }
  return result;
}

// Inline error panel for a data-bearing component: fixed title and one
// sentence, a Retry action, and no exception text. The marker attributes let
// the browser suite and styles identify the state.
export function sectionFailure(
  kind: FailureKind,
  label: string,
  wrapperClass = "dashboard-panel",
): string {
  const heading = esc(label);
  return `<section class="${wrapperClass} section-failure" data-section-state="error" data-failure-kind="${kind}" role="alert">
  <div class="section-heading"><h2>${heading}</h2><span class="badge danger">Unavailable</span></div>
  <div class="inline-error"><div><strong>${titles[kind]}</strong><p>${details[kind]}</p></div><button type="button" class="secondary compact" data-action="refresh" aria-label="Retry ${heading}">Retry</button></div>
</section>`;
}

// Draw loaded data, or an inline internal-fault state if rendering throws.
export function drawSection<T>(
  label: string,
  value: T,
  draw: (value: T) => string,
  wrapperClass = "dashboard-panel",
): string {
  try {
    return draw(value);
  } catch (error) {
    logFailure(`Section "${label}" display`, error);
    return sectionFailure("internal", label, wrapperClass);
  }
}

// Load and draw one section in a single call.
export async function renderSection<T>(
  label: string,
  load: () => Promise<T>,
  draw: (value: T) => string,
  wrapperClass = "dashboard-panel",
): Promise<string> {
  const result = await loadSection(label, load);
  if (!result.ok) return sectionFailure(result.kind, label, wrapperClass);
  return drawSection(label, result.value, draw, wrapperClass);
}

// Loading state for a data-bearing component: a small skeleton block with
// status semantics. Empty and loaded states are rendered by each page.
export function loadingMarkup(label: string, lines = 3): string {
  const bars = Array.from(
    { length: lines },
    (_, index) => `<span class="skeleton-line" aria-hidden="true"></span>`,
  ).join("");
  return `<div class="skeleton" role="status" aria-label="Loading ${esc(label)}">${bars}</div>`;
}

// Page-level fallback: only for a gateway that cannot be reached at all.
export function gatewayFallbackMarkup(): string {
  return `<section class="empty-state" data-page-state="gateway" role="alert"><h2>Workspace unavailable</h2><p>The gateway could not be reached. Check that it is running, then try again.</p><button type="button" class="secondary" data-action="refresh">Try again</button></section>`;
}

// Page-level inline failure for a non-gateway fault while loading a page.
export function pageFailureMarkup(kind: FailureKind): string {
  return `<div data-page-state="${kind}" role="alert"><div class="inline-error"><div><strong>${titles[kind]}</strong><p>${details[kind]}</p></div><button type="button" class="secondary compact" data-action="refresh">Retry</button></div></div>`;
}
