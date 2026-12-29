// Overview health verdict derived from the facts the dashboard already reads:
// replica reporting, dropped logs, blocked traffic, protection totals and the
// certificate assigned to each application. No extra API request is made.
import type { Certificate } from "./types";
import type { ProtectionTotals } from "./protection-status";
import { statusBadge, type StatusKey } from "./status";

export type HealthLevel = "healthy" | "degraded" | "attention";

export type HealthSite = {
  id: number;
  enabled?: boolean;
  certificate_id?: number | null;
};

export type HealthNotice = {
  tone: "warning" | "danger";
  text: string;
  href: string;
};

export type HealthVerdict = {
  level: HealthLevel;
  summary: string;
  notices: HealthNotice[];
};

export type HealthInput = {
  reportingReplicas: number;
  droppedLogs: number;
  totals: { requests: number; blocked: number };
  minutes: number;
  protectionTotals: ProtectionTotals;
  sites: HealthSite[];
  certs: Certificate[];
};

const BLOCKED_SHARE_LIMIT = 0.25;
const BLOCKED_MIN_REQUESTS = 20;
const EXPIRING_DAYS = 14;
const DAY_MS = 86400000;
const MAX_NOTICES = 4;

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;

function certificateNotices(
  sites: HealthSite[],
  certs: Certificate[],
): HealthNotice[] {
  const byID = new Map(certs.map((cert) => [cert.id, cert]));
  let missing = 0;
  let expired = 0;
  let expiring = 0;
  for (const site of sites) {
    if (site.enabled === false) continue;
    if (site.certificate_id === null || site.certificate_id === undefined) {
      missing++;
      continue;
    }
    const cert = byID.get(site.certificate_id);
    if (!cert) {
      expired++;
      continue;
    }
    const until = cert.not_after ? Date.parse(cert.not_after) : NaN;
    if (
      cert.validity === "expired" ||
      cert.validity !== "valid" ||
      !Number.isFinite(until) ||
      until <= Date.now()
    ) {
      expired++;
    } else if (until - Date.now() <= EXPIRING_DAYS * DAY_MS) {
      expiring++;
    }
  }
  const notices: HealthNotice[] = [];
  if (expired) {
    notices.push({
      tone: "danger",
      text: `${plural(expired, "application certificate", "application certificates")} expired or unavailable`,
      href: "#applications",
    });
  }
  if (missing) {
    notices.push({
      tone: "warning",
      text: `${plural(missing, "application has", "applications have")} no TLS certificate`,
      href: "#applications",
    });
  }
  if (expiring) {
    notices.push({
      tone: "warning",
      text: `${plural(expiring, "certificate expires", "certificates expire")} within ${EXPIRING_DAYS} days`,
      href: "#certificates",
    });
  }
  return notices;
}

function trafficNotices(input: HealthInput): HealthNotice[] {
  const notices: HealthNotice[] = [];
  const { requests, blocked } = input.totals;
  const share = requests > 0 ? blocked / requests : 0;
  if (requests >= BLOCKED_MIN_REQUESTS && share >= BLOCKED_SHARE_LIMIT) {
    const percent = new Intl.NumberFormat(undefined, {
      maximumFractionDigits: 0,
    }).format(share * 100);
    notices.push({
      tone: "warning",
      text: `${percent}% of requests were blocked in the last ${input.minutes} minutes`,
      href: "#activity?blocked=true",
    });
  }
  return notices;
}

function protectionNotices(totals: ProtectionTotals): HealthNotice[] {
  const notices: HealthNotice[] = [];
  if (totals.unprotected > 0) {
    notices.push({
      tone: "danger",
      text: `${plural(totals.unprotected, "application is", "applications are")} not protected`,
      href: "#applications?protection=unprotected",
    });
  }
  if (totals.partial > 0) {
    notices.push({
      tone: "warning",
      text: `${plural(totals.partial, "application is", "applications are")} partly protected`,
      href: "#applications?protection=partial",
    });
  }
  if (totals.watching > 0) {
    notices.push({
      tone: "warning",
      text: `${plural(totals.watching, "application is", "applications are")} watching only`,
      href: "#applications?protection=watching",
    });
  }
  return notices;
}

function replicaNotices(input: HealthInput): HealthNotice[] {
  const notices: HealthNotice[] = [];
  if (input.reportingReplicas === 0) {
    notices.push({
      tone: "danger",
      text: "No gateway replica is reporting telemetry",
      href: "#system",
    });
  }
  if (input.droppedLogs > 0) {
    notices.push({
      tone: "danger",
      text: `${plural(input.droppedLogs, "access log was", "access logs were")} dropped since start`,
      href: "#system",
    });
  }
  return notices;
}

export function healthVerdict(input: HealthInput): HealthVerdict {
  const notices = [
    ...replicaNotices(input),
    ...protectionNotices(input.protectionTotals),
    ...certificateNotices(input.sites, input.certs),
    ...trafficNotices(input),
  ];
  const level: HealthLevel = notices.some((notice) => notice.tone === "danger")
    ? "attention"
    : notices.length
      ? "degraded"
      : "healthy";
  const dangers = notices.filter((notice) => notice.tone === "danger");
  const warnings = notices.filter((notice) => notice.tone === "warning");
  return {
    level,
    summary:
      level === "healthy"
        ? "Nothing needs attention right now."
        : level === "degraded"
          ? "Some items may need your attention."
          : "Items need attention now.",
    // Every danger item stays listed; the cap only trims warning items.
    notices: [
      ...dangers,
      ...warnings.slice(0, Math.max(0, MAX_NOTICES - dangers.length)),
    ],
  };
}

const badgeKey: Record<HealthLevel, StatusKey> = {
  healthy: "health-healthy",
  degraded: "health-degraded",
  attention: "health-attention",
};

export function healthVerdictMarkup(
  verdict: HealthVerdict,
  esc: (value: unknown) => string,
) {
  const notices = verdict.notices.length
    ? `<ul class="health-notices">${verdict.notices
        .map(
          (notice) =>
            `<li class="health-notice health-notice--${notice.tone}"><a href="${esc(notice.href)}">${esc(notice.text)}</a></li>`,
        )
        .join("")}</ul>`
    : "";
  return `<section class="health-verdict health-verdict--${verdict.level}" aria-label="Gateway health" data-health="${verdict.level}"><div class="health-verdict-head">${statusBadge(badgeKey[verdict.level])}<p class="health-verdict-summary">${esc(verdict.summary)}</p>${notices}</div></section>`;
}
