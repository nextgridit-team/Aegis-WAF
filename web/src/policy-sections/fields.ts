export const mib = (bytes: number): number => Math.round(bytes / 1048576);

export const numberField = (
  key: string,
  label: string,
  value: number,
  max: number,
) =>
  `<label class="field">${label}<input type="number" name="${key}" min="${key.endsWith("body_kib") ? 4 : 1}" max="${max}" value="${value}" required></label>`;

export const checkField = (key: string, label: string, value: boolean) =>
  `<label class="check"><input type="checkbox" name="${key}" ${value ? "checked" : ""}><span>${label}</span></label>`;
