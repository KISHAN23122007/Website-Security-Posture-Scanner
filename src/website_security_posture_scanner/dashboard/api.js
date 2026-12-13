"use strict";

/**
 * Same-origin FastAPI client for the Cehpoint Security Posture Dashboard.
 * Never attaches forwarding headers or stores tokens in browser storage.
 */

export class ApiError extends Error {
  constructor(message, { status = 0, errorCode = null, payload = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.errorCode = errorCode;
    this.payload = payload;
  }
}

function parseApiErrorPayload(payload, status) {
  if (payload && typeof payload === "object") {
    const detail = payload.detail;
    if (detail && typeof detail === "object" && !Array.isArray(detail)) {
      return {
        errorCode: detail.error_code || null,
        message: detail.detail || `Request failed with status ${status}.`,
      };
    }
    if (Array.isArray(detail) && detail.length > 0) {
      const first = detail[0];
      const loc = Array.isArray(first.loc) ? first.loc.join(".") : "request";
      return {
        errorCode: "validation_error",
        message: `${loc}: ${first.msg || "Invalid request payload."}`,
      };
    }
    if (typeof detail === "string") {
      return { errorCode: null, message: detail };
    }
  }
  return {
    errorCode: null,
    message: `Request failed with HTTP status ${status}.`,
  };
}

async function requestJson(path, options = {}) {
  const { method = "GET", body = undefined, signal = undefined } = options;
  const headers = { Accept: "application/json" };
  let serializedBody;
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    serializedBody = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: serializedBody,
      credentials: "same-origin",
      cache: "no-store",
      signal,
    });
  } catch (networkErr) {
    throw new ApiError(
      networkErr && networkErr.message
        ? `Network error: ${networkErr.message}`
        : "Unable to reach local backend API.",
      { status: 0, errorCode: "network_error" }
    );
  }

  let parsed = null;
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    try {
      parsed = await response.json();
    } catch {
      parsed = null;
    }
  }

  if (!response.ok) {
    const info = parseApiErrorPayload(parsed, response.status);
    throw new ApiError(info.message, {
      status: response.status,
      errorCode: info.errorCode,
      payload: parsed,
    });
  }

  return parsed;
}

export async function mapWithConcurrency(items, concurrency, worker) {
  const list = Array.from(items);
  const results = new Array(list.length);
  let cursor = 0;
  const limit = Math.max(1, Math.min(concurrency, list.length || 1));

  async function runWorker() {
    while (cursor < list.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await worker(list[idx], idx);
    }
  }

  await Promise.all(Array.from({ length: limit }, () => runWorker()));
  return results;
}

export const api = Object.freeze({
  getHealth: () => requestJson("/health"),

  listSites: (includeInactive = false) =>
    requestJson(`/api/sites?include_inactive=${includeInactive ? "true" : "false"}`),
  getSite: (siteId) => requestJson(`/api/sites/${encodeURIComponent(siteId)}`),
  registerSite: (payload) =>
    requestJson("/api/sites", { method: "POST", body: payload }),
  softDeleteSite: (siteId) =>
    requestJson(`/api/sites/${encodeURIComponent(siteId)}`, { method: "DELETE" }),
  reactivateSite: (siteId) =>
    requestJson(`/api/sites/${encodeURIComponent(siteId)}/reactivate`, {
      method: "POST",
    }),

  listSiteChallenges: (siteId) =>
    requestJson(`/api/sites/${encodeURIComponent(siteId)}/verification/challenges`),
  issueChallenge: (siteId, payload) =>
    requestJson(`/api/sites/${encodeURIComponent(siteId)}/verification/challenges`, {
      method: "POST",
      body: payload,
    }),
  verifyChallenge: (challengeId) =>
    requestJson(`/api/verification/challenges/${encodeURIComponent(challengeId)}/verify`, {
      method: "POST",
    }),

  listSiteScans: (siteId) =>
    requestJson(`/api/sites/${encodeURIComponent(siteId)}/scans`),
  getScan: (scanId) => requestJson(`/api/scans/${encodeURIComponent(scanId)}`),
  triggerSiteScan: (siteId, payload) =>
    requestJson(`/api/sites/${encodeURIComponent(siteId)}/scans`, {
      method: "POST",
      body: payload,
    }),
  listScanChecks: (scanId) =>
    requestJson(`/api/scans/${encodeURIComponent(scanId)}/checks`),
  listScanObservations: (scanId) =>
    requestJson(`/api/scans/${encodeURIComponent(scanId)}/observations`),
  listScanLifecycleEvents: (scanId) =>
    requestJson(`/api/scans/${encodeURIComponent(scanId)}/lifecycle-events`),
  printableReportUrl: (scanId) => `/api/scans/${encodeURIComponent(scanId)}/report`,

  listSiteFindings: (siteId, { lifecycleState = "", severity = "" } = {}) => {
    const params = new URLSearchParams();
    if (lifecycleState) params.set("lifecycle_state", lifecycleState);
    if (severity) params.set("severity", severity);
    const qs = params.toString();
    return requestJson(
      `/api/sites/${encodeURIComponent(siteId)}/findings${qs ? `?${qs}` : ""}`
    );
  },
  getFindingEvents: (findingId) =>
    requestJson(`/api/findings/${encodeURIComponent(findingId)}/events`),

  listBatches: (limit = 50) =>
    requestJson(`/api/batches?limit=${encodeURIComponent(limit)}`),
  getBatch: (batchId) => requestJson(`/api/batches/${encodeURIComponent(batchId)}`),
  createBatch: (payload) =>
    requestJson("/api/batches", { method: "POST", body: payload }),

  listSchedules: (limit = 100) =>
    requestJson(`/api/schedules?limit=${encodeURIComponent(limit)}`),
  getSiteSchedule: (siteId) =>
    requestJson(`/api/sites/${encodeURIComponent(siteId)}/schedule`),
  configureSiteSchedule: (siteId, payload) =>
    requestJson(`/api/sites/${encodeURIComponent(siteId)}/schedule`, {
      method: "PUT",
      body: payload,
    }),
  runDueSchedules: (payload) =>
    requestJson("/api/schedules/run-due", { method: "POST", body: payload }),

  listRegressions: ({ siteId = null, scanId = null, limit = 100 } = {}) => {
    const params = new URLSearchParams();
    if (siteId !== null) params.set("site_id", String(siteId));
    if (scanId !== null) params.set("scan_id", String(scanId));
    params.set("limit", String(limit));
    return requestJson(`/api/regressions?${params.toString()}`);
  },
  evaluateScanRegressions: (scanId) =>
    requestJson(`/api/scans/${encodeURIComponent(scanId)}/evaluate-regressions`, {
      method: "POST",
    }),

  listNotifications: ({ siteId = null, status = "", limit = 100 } = {}) => {
    const params = new URLSearchParams();
    if (siteId !== null) params.set("site_id", String(siteId));
    if (status) params.set("status", status);
    params.set("limit", String(limit));
    return requestJson(`/api/notifications?${params.toString()}`);
  },
  dispatchNotifications: (limit = 20) =>
    requestJson(`/api/notifications/dispatch?limit=${encodeURIComponent(limit)}`, {
      method: "POST",
    }),
});
