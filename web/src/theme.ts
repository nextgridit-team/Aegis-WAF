import { icon } from "./ui";
const preference = matchMedia("(prefers-color-scheme: dark)");
let saved: string | null = null;
try {
  saved = localStorage.getItem("aegis-theme");
} catch {
  /* Storage may be disabled. */
}
function themeIcon(theme: string) {
  return icon(theme === "dark" ? "sun" : "moon");
}
function themeTitle(theme: string) {
  return theme === "dark" ? "Switch to light mode" : "Switch to dark mode";
}
function applyTheme(theme: string) {
  document.documentElement.dataset.theme = theme;
  document
    .querySelectorAll<HTMLButtonElement>('[data-action="toggle-theme"]')
    .forEach((button) => {
      button.innerHTML = themeIcon(theme);
      button.title = themeTitle(theme);
      button.setAttribute("aria-pressed", String(theme === "dark"));
    });
}
applyTheme(
  saved === "light" || saved === "dark"
    ? saved
    : preference.matches
      ? "dark"
      : "light",
);
preference.addEventListener("change", (event) => {
  if (saved !== "light" && saved !== "dark")
    applyTheme(event.matches ? "dark" : "light");
});
export function toggleTheme() {
  saved = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  try {
    localStorage.setItem("aegis-theme", saved);
  } catch {
    /* Keep the current session preference. */
  }
  applyTheme(saved);
}
export function themeControl() {
  const dark = document.documentElement.dataset.theme === "dark";
  const theme = dark ? "dark" : "light";
  return `<button type="button" data-action="toggle-theme" class="icon-button theme-toggle" aria-label="Switch color theme" title="${themeTitle(theme)}" aria-pressed="${dark}">${themeIcon(theme)}</button>`;
}
