export type AppRoute = {
  page: string;
  requestID?: number;
  policyID?: number | null;
  applicationID?: number;
  query: URLSearchParams;
  raw: string;
};

const aliases: Record<string, string> = {
  overview: "dashboard",
  sites: "applications",
  "proxy-hosts": "applications",
  acme: "authorities",
};

const pages = [
  "alerts",
  "system",
  "address-objects",
  "policies",
  "cloudflare",
  "ai",
  "proposals",
  "suggestions",
  "rule-feeds",
  "signature-sets",
  "live-map",
  "dashboard",
  "certificates",
  "applications",
  "application-access",
  "authorities",
  "activity",
  "rules",
  "traffic",
  "account",
];

const labels: Record<string, string> = {
  "live-map": "Live traffic",
  "address-objects": "Address objects",
  "rule-feeds": "Rules",
  "signature-sets": "Rules",
  policies: "Policies",
  cloudflare: "Cloudflare",
  alerts: "Alerts",
  system: "System",
  ai: "Agent access",
  proposals: "Proposals",
  suggestions: "Suggestions",
  dashboard: "Dashboard",
  certificates: "Certificates",
  applications: "Applications",
  "application-access": "Application access",
  authorities: "Certificate authorities",
  activity: "Audit & requests",
  rules: "Rules",
  traffic: "Traffic",
  account: "Account",
};

// parseRoute resolves a location hash into the page that renders it and the
// identifiers a routed detail view needs. Unknown addresses fall back to the
// Dashboard.
export function parseRoute(hash: string): AppRoute {
  const raw = hash.replace(/^#/, "");
  const [path, queryString = ""] = raw.split("?");
  const query = new URLSearchParams(queryString);
  const request = /^requests\/(\d+)$/.exec(path);
  if (request)
    return { page: "requests", requestID: Number(request[1]), query, raw };
  const policy = /^policies\/(\d+)\/edit$/.exec(path);
  if (policy)
    return { page: "policy-editor", policyID: Number(policy[1]), query, raw };
  if (path === "policies/new" || path === "policies/new/edit")
    return { page: "policy-editor", policyID: null, query, raw };
  // Addressed view tabs: applications/<id>/<tab> and alerts/<tab> (#468).
  const application = /^applications\/(\d+)(?:\/[a-z-]+)?$/.exec(path);
  if (application)
    return {
      page: "applications",
      applicationID: Number(application[1]),
      query,
      raw,
    };
  if (/^alerts\/[a-z]+$/.test(path)) return { page: "alerts", query, raw };
  // Audit & requests has two addressed views: the request search at
  // #activity and the audit trail at #activity/audit (#470).
  if (/^activity(\/audit)?$/.test(path))
    return { page: "activity", query, raw };
  const page = aliases[path] || (pages.includes(path) ? path : "dashboard");
  return { page, query, raw: raw || "dashboard" };
}

export function routeTitle(route: AppRoute): string {
  if (route.page === "requests") return `Request #${route.requestID}`;
  if (route.page === "policy-editor")
    return route.policyID === null ? "Create policy" : "Edit policy";
  return labels[route.page] || labels.dashboard;
}

export function routeLabel(route: AppRoute): string {
  if (route.page === "requests") return "Request details";
  if (route.page === "policy-editor") return "Policy editor";
  return routeTitle(route);
}
