// Activity views (#470): the request search and the audit trail are two
// addressed views. Requests is the default at #activity, so every existing
// link into the request search keeps its meaning; the audit trail lives at
// #activity/audit. Each view keeps its own filters in its own address, so a
// view survives reload and the back button moves between them.
export type ActivityView = "requests" | "audit";
export type ActivityViewTab = {
  key: ActivityView;
  label: string;
  href: string;
};

export const activityViews: readonly ActivityViewTab[] = [
  { key: "requests", label: "Requests", href: "#activity" },
  { key: "audit", label: "Audit trail", href: "#activity/audit" },
];

// viewFromAddress reads the view from a location hash, defaulting to the
// request search so an unknown address never opens an empty page.
export function viewFromAddress(hash: string = location.hash): ActivityView {
  const path = hash.replace(/^#/, "").split("?")[0];
  return path === "activity/audit" ? "audit" : "requests";
}

// viewBase is the address without its query: the form the filter forms write
// back into, so applying or clearing filters stays in the current view.
export function viewBase(view: ActivityView = viewFromAddress()): string {
  return view === "audit" ? "activity/audit" : "activity";
}
