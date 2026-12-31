// Shared three-step guide for connecting the first application.
//
// The Applications page shows these steps when the list is empty, and the
// dashboard uses the same guide as its one next step while no application
// exists. Callers give the heading and, only where the page has no other main
// action, the main button, so the guide never adds a second primary button.
import { button, esc } from "./ui";

export type FirstApplicationGuide = {
  heading: string;
  /** Main action shown under the heading; omit when the page header holds it. */
  action?: string;
};

export function firstApplicationGuide(options: FirstApplicationGuide): string {
  const action = options.action ?? "";
  return `<section class="application-panel application-start"><span class="application-eyebrow">YOUR FIRST APPLICATION</span><h2>${esc(options.heading)}</h2><p>Bring your domain, upstream address and certificate together, then review what your application receives.</p>${action}<ol><li><strong>Prepare TLS</strong><p>Request a certificate or upload one you already have.</p>${button("issue", "Request certificate", "secondary")}${button("upload", "Upload PEM", "subtle")}</li><li><strong>Connect your application</strong><p>Set its domains and upstream, test the connection, and choose an initial policy. Review its mode before saving.</p>${button("new-site", "Add application", "secondary")}</li><li><strong>Verify and tune</strong><p>Point client DNS at Aegis, send a request and inspect the result here. Observe records matches while allowing traffic.</p></li></ol></section>`;
}
