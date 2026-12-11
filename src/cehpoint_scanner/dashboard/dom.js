"use strict";

/**
 * Safe DOM element constructors and formatting helpers.
 * Strictly uses textContent, createElement/createElementNS, and CSS classes.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

export const CHECK_LABELS = Object.freeze({
  security_headers: "HTTP Security Headers",
  tls: "TLS Protocols & Ciphers",
  certificate: "TLS Certificate & Expiry",
  cookies: "Cookie Security Flags",
  https_redirect: "HTTP-to-HTTPS Redirects",
  mixed_content: "Landing-Page Mixed Content",
  exposed_paths: "Exposed Sensitive Files",
});

export const SEVERITY_ORDER = Object.freeze([
  "critical",
  "high",
  "medium",
  "low",
  "informational",
]);

export const SEVERITY_LABELS = Object.freeze({
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Informational",
});

export function clear(node) {
  while (node && node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function el(tag, options = {}, children = []) {
  const node = document.createElement(tag);
  if (options.className) {
    node.className = options.className;
  }
  if (options.text !== undefined && options.text !== null) {
    node.textContent = String(options.text);
  }
  if (options.attrs) {
    for (const [key, value] of Object.entries(options.attrs)) {
      if (value !== undefined && value !== null) {
        node.setAttribute(key, String(value));
      }
    }
  }
  if (options.dataset) {
    for (const [key, value] of Object.entries(options.dataset)) {
      if (value !== undefined && value !== null) {
        node.dataset[key] = String(value);
      }
    }
  }
  const childList = Array.isArray(children) ? children : [children];
  for (const child of childList) {
    if (child === null || child === undefined || child === false) {
      continue;
    }
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

export function svgEl(tag, attrs = {}, children = []) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value !== undefined && value !== null) {
      node.setAttribute(key, String(value));
    }
  }
  const childList = Array.isArray(children) ? children : [children];
  for (const child of childList) {
    if (child) {
      node.appendChild(child);
    }
  }
  return node;
}

export function formatUtc(isoValue) {
  if (!isoValue) {
    return "—";
  }
  const parsed = new Date(isoValue);
  if (Number.isNaN(parsed.getTime())) {
    return String(isoValue);
  }
  const yyyy = parsed.getUTCFullYear();
  const mm = String(parsed.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(parsed.getUTCDate()).padStart(2, "0");
  const hh = String(parsed.getUTCHours()).padStart(2, "0");
  const min = String(parsed.getUTCMinutes()).padStart(2, "0");
  const ss = String(parsed.getUTCSeconds()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${hh}:${min}:${ss} UTC`;
}

export function formatShortUtc(isoValue) {
  if (!isoValue) {
    return "—";
  }
  const parsed = new Date(isoValue);
  if (Number.isNaN(parsed.getTime())) {
    return String(isoValue);
  }
  const mm = String(parsed.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(parsed.getUTCDate()).padStart(2, "0");
  const hh = String(parsed.getUTCHours()).padStart(2, "0");
  const min = String(parsed.getUTCMinutes()).padStart(2, "0");
  return `${mm}-${dd} ${hh}:${min}`;
}

export function formatShortUtcWithSeconds(isoValue) {
  if (!isoValue) {
    return "—";
  }
  const parsed = new Date(isoValue);
  if (Number.isNaN(parsed.getTime())) {
    return String(isoValue);
  }
  const mm = String(parsed.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(parsed.getUTCDate()).padStart(2, "0");
  const hh = String(parsed.getUTCHours()).padStart(2, "0");
  const min = String(parsed.getUTCMinutes()).padStart(2, "0");
  const sec = String(parsed.getUTCSeconds()).padStart(2, "0");
  return `${mm}-${dd} ${hh}:${min}:${sec}`;
}

export function checkTitle(checkId) {
  return CHECK_LABELS[checkId] || checkId;
}

export function statusBadge(label, variant = "neutral") {
  return el("span", {
    className: `badge badge-${variant}`,
    text: label,
  });
}

export function postureVariant(scan) {
  if (!scan || !scan.is_complete_coverage || scan.posture_score === null) {
    return "unscored";
  }
  const s = scan.posture_score;
  if (s >= 90) return "strong";
  if (s >= 75) return "good";
  if (s >= 60) return "medium";
  if (s >= 40) return "high";
  return "critical";
}

export function scanStatusVariant(status) {
  switch (status) {
    case "completed":
      return "ok";
    case "partial":
      return "warn";
    case "failed":
    case "aborted":
      return "critical";
    case "running":
    case "queued":
      return "info";
    default:
      return "neutral";
  }
}

export function verificationVariant(site) {
  if (!site.is_active) {
    return "neutral";
  }
  if (site.verification_status === "verified") {
    return site.is_local_lab ? "info" : "ok";
  }
  if (site.verification_status === "failed" || site.verification_status === "expired") {
    return "critical";
  }
  return "warn";
}

export function lifecycleVariant(state) {
  switch (state) {
    case "new":
      return "info";
    case "reappeared":
      return "critical";
    case "persistent":
      return "warn";
    case "resolved":
      return "ok";
    default:
      return "neutral";
  }
}

export function isTerminalScanStatus(status) {
  return (
    status === "completed" ||
    status === "partial" ||
    status === "failed" ||
    status === "aborted"
  );
}

export function isSafeHttpUrl(url) {
  if (typeof url !== "string" || !url.trim()) {
    return false;
  }
  try {
    const parsed = new URL(url, window.location.origin);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function createEmptyState(title, description) {
  return el("div", { className: "empty-slot-box" }, [
    el("p", { className: "empty-slot-title", text: title }),
    el("p", { className: "empty-slot-desc", text: description }),
  ]);
}

export function createLoadingState(message = "Synchronizing telemetry from backend...") {
  return el("div", { className: "loading-box" }, [
    el("span", { className: "spinner", attrs: { "aria-hidden": "true" } }),
    el("span", { text: message }),
  ]);
}

export function formatErrorBannerText(err) {
  if (!err) {
    return "Unexpected API request failure.";
  }
  if (err.errorCode) {
    return `${err.errorCode}: ${err.message}`;
  }
  return err.message || String(err);
}

const REDUCED_MOTION_QUERY = "(prefers-reduced-motion: reduce)";

export function prefersReducedMotion() {
  return (
    typeof window.matchMedia === "function" &&
    window.matchMedia(REDUCED_MOTION_QUERY).matches
  );
}

/**
 * Add a one-shot entrance class without leaving it behind on later renders.
 * Re-renders rebuild nodes, so the class only replays when explicitly requested.
 */
export function applyEntranceClass(node, className = "is-entering", durationMs = 900) {
  if (!node || prefersReducedMotion()) {
    return;
  }
  node.classList.add(className);
  window.setTimeout(() => {
    node.classList.remove(className);
  }, durationMs);
}

/**
 * Count a numeric readout up to its final value. Falls back to the final value
 * when reduced motion is requested or the value is not numeric.
 */
const numberAnimationFrames = new WeakMap();

export function animateNumber(node, target, options = {}) {
  if (!node) {
    return;
  }
  const previousFrame = numberAnimationFrames.get(node);
  if (previousFrame !== undefined) {
    window.cancelAnimationFrame(previousFrame);
    numberAnimationFrames.delete(node);
  }
  const {
    from = 0,
    duration = 720,
    format = (value) => String(Math.round(value)),
  } = options;
  const end = Number(target);
  if (!Number.isFinite(end)) {
    node.textContent = "—";
    return;
  }
  if (prefersReducedMotion() || duration <= 0) {
    node.textContent = format(end);
    return;
  }
  let startTime = null;
  const step = (timestamp) => {
    // A tab switch can detach the old chart before its next frame. Do not let
    // that stale animation continue running against an obsolete node.
    if (!node.isConnected) {
      numberAnimationFrames.delete(node);
      return;
    }
    if (startTime === null) {
      startTime = timestamp;
    }
    const progress = Math.min(1, (timestamp - startTime) / duration);
    const eased = 1 - Math.pow(1 - progress, 3);
    node.textContent = format(from + (end - from) * eased);
    if (progress < 1) {
      numberAnimationFrames.set(node, window.requestAnimationFrame(step));
    } else {
      numberAnimationFrames.delete(node);
    }
  };
  numberAnimationFrames.set(node, window.requestAnimationFrame(step));
}

export function createSkeleton(lineCount = 3) {
  const stack = el("div", {
    className: "skeleton-stack",
    attrs: { "aria-hidden": "true" },
  });
  for (let index = 0; index < lineCount; index += 1) {
    stack.appendChild(el("span", { className: "skeleton-line" }));
  }
  return stack;
}
