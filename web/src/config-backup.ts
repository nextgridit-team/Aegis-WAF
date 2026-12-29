import { esc, table } from "./ui";
import { UserError } from "./failure";
import type { RecoveryDependency } from "./types";

export type ImportChange = {
  section: string;
  action: string;
  name: string;
  detail?: string;
};
export type ImportReport = {
  dry_run: boolean;
  changes: ImportChange[];
  summary: Record<string, [number, number, number]>;
  warnings?: string[];
  recovery?: { site: string; missing: RecoveryDependency[] }[];
};

type Context = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  notice: (message: string, error?: boolean) => void;
  handleError: (error: unknown) => Promise<void>;
};

export const recoveryLabel = (kind: string) =>
  kind === "certificate_key"
    ? "Certificate private key"
    : kind === "access_gate"
      ? "Access gate"
      : kind;

const recoveryMarkup = (recovery?: ImportReport["recovery"]) =>
  !recovery?.length
    ? ""
    : `<div class="bundle-recovery"><h3>Applications waiting for recovery</h3>
      <p class="muted">These applications were restored disabled. Restore each missing item, then enable the application — or waive it with a reason.</p>
      ${recovery
        .map(
          (entry) =>
            `<article class="bundle-recovery-site"><strong>${esc(entry.site)}</strong><ul>${entry.missing
              .map(
                (dep) =>
                  `<li><strong>${esc(recoveryLabel(dep.kind))}</strong><p>${esc(dep.detail)}</p><small>${esc(dep.action)}</small></li>`,
              )
              .join("")}</ul></article>`,
        )
        .join("")}<a href="#applications">Open applications</a></div>`;

const reportMarkup = (report: ImportReport) => {
  const rows = Object.entries(report.summary || {})
    .filter(([, counts]) => counts.some((n) => n > 0))
    .map(([section, counts]) => [
      esc(section.replaceAll("_", " ")),
      String(counts[0]),
      String(counts[1]),
      String(counts[2]),
    ]);
  return (
    `<h3>${report.dry_run ? "Bundle check · nothing applied" : "Bundle restored"}</h3>` +
    (rows.length
      ? table(
          [
            "Section",
            { label: "Created", align: "right" },
            { label: "Updated", align: "right" },
            { label: "Skipped", align: "right" },
          ],
          rows,
          "Bundle import summary",
        )
      : "") +
    (report.warnings?.length
      ? `<div class="notice warning">${report.warnings.map(esc).join("<br>")}</div>`
      : "") +
    recoveryMarkup(report.recovery)
  );
};

export const configBackupMarkup = () =>
  `<section class="dashboard-panel backup-panel" id="config-backup"><div class="section-heading"><h2>Configuration backup</h2><span class="muted">Export or restore</span></div>
    <p class="muted">Download a secret-free bundle, or check one before restoring it.</p>
    <p><a href="/api/config-export" download="aegis-config-bundle.json">Download configuration bundle</a></p>
    <form id="config-import-form">
      <label class="field">Bundle file<input type="file" name="bundle" accept="application/json,.json" required></label>
      <div class="form-actions"><button type="button" class="secondary" id="config-check">Check bundle</button><button type="submit" class="secondary" id="config-apply" disabled>Restore bundle</button></div>
    </form>
    <div id="config-import-report" class="bundle-report" role="status"></div>
  </section>`;

export function bindConfigBackup(view: HTMLElement, c: Context) {
  const form = view.querySelector<HTMLFormElement>("#config-import-form");
  if (!form) return;
  const fileInput = form.querySelector<HTMLInputElement>("input[name=bundle]")!;
  const check = view.querySelector<HTMLButtonElement>("#config-check")!;
  const apply = view.querySelector<HTMLButtonElement>("#config-apply")!;
  const target = view.querySelector<HTMLElement>("#config-import-report")!;
  let bundle: unknown = null;
  let busy = false;
  const read = async () => {
    const file = fileInput.files?.[0];
    if (!file) throw new UserError("Choose a bundle file first.");
    if (file.size > 32 * 1024 * 1024)
      throw new UserError("Bundle file is larger than the 32 MiB limit.");
    try {
      return JSON.parse(await file.text()) as unknown;
    } catch {
      throw new UserError("The bundle file is not valid JSON.");
    }
  };
  const run = async (dry: boolean) => {
    if (busy) return;
    busy = true;
    check.disabled = true;
    apply.disabled = true;
    try {
      if (!bundle) bundle = await read();
      const report = await c.api<ImportReport>("/config-import", "POST", {
        bundle,
        dry_run: dry,
      });
      target.innerHTML = reportMarkup(report);
      if (dry) apply.disabled = false;
      else {
        bundle = null;
        form.reset();
        c.notice(
          "Bundle restored. Review the recovery list before enabling restored applications.",
        );
      }
    } catch (error) {
      await c.handleError(error);
    } finally {
      busy = false;
      check.disabled = false;
    }
  };
  fileInput.addEventListener("change", () => {
    bundle = null;
    apply.disabled = true;
    target.innerHTML = "";
  });
  check.addEventListener("click", () => void run(true));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!apply.disabled) void run(false);
  });
}
