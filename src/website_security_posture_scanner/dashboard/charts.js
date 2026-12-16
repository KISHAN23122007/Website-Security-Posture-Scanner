"use strict";

/**
 * Pure SVG data visualizations: posture gauge, severity donut, posture trend,
 * scan activity timeline and site sparklines.
 *
 * Every value comes from backend records passed in by the view layer. All SVG
 * elements use DOM/SVG namespace APIs and attribute updates, so no inline
 * styles or external chart libraries are needed.
 */

import {
  SEVERITY_LABELS,
  SEVERITY_ORDER,
  animateNumber,
  clear,
  el,
  formatShortUtc,
  formatShortUtcWithSeconds,
  formatUtc,
  postureVariant,
  prefersReducedMotion,
  statusBadge,
  svgEl,
} from "/static/dom.js";

const GAUGE_RADIUS = 60;
const GAUGE_CIRCUMFERENCE = 2 * Math.PI * GAUGE_RADIUS;
const DAY_MS = 86400000;
const TREND_MAX_POINTS = 40;
const GAUGE_FILL_MS = 1400;
const BAR_FILL_MS = 1400;
const GAUGE_SETTLE_MS = 220;
const BAR_RISE_MS = 1100;
const LINE_DRAW_MS = 1250;
const AREA_REVEAL_MS = 1250;
const STAGGER_STEP_MS = 90;
const LINE_DRAW_REASON = "line-draw";
const AREA_REVEAL_REASON = "area-reveal";
const POINT_REVEAL_REASON = "point-reveal";

/** Signatures prevent entrance animations from replaying on unrelated re-renders. */
let lastGaugeSignature = null;
let lastTrendSignature = null;
let lastSeveritySignature = null;
let lastActivitySignature = null;

/**
 * A view activation rebuilds its chart DOM. Clear the data signatures before
 * that render so unchanged data can replay the normal entrance animations.
 */
export function resetChartAnimationSignatures() {
  lastGaugeSignature = null;
  lastTrendSignature = null;
  lastSeveritySignature = null;
  lastActivitySignature = null;
}

const NO_ANIMATION = "0";
const DOT_VISIBLE = "none";
const SCAN_OK = "ok";
const SCAN_WARN = "warn";
const SCAN_CRIT = "crit";

function nextFrame(callback) {
  if (typeof window.requestAnimationFrame !== "function") {
    callback();
    return;
  }
  window.requestAnimationFrame(() => {
    window.requestAnimationFrame(callback);
  });
}

function scanTime(scan) {
  return new Date(scan.finished_at || scan.queued_at || 0).getTime();
}

function isScoredScan(scan) {
  return Boolean(scan && scan.is_complete_coverage && scan.posture_score !== null);
}

export function filterScansByRange(scans, range, nowMs = Date.now()) {
  if (!Array.isArray(scans)) return [];
  if (range === "all") return scans;
  const days = range === "90d" ? 90 : 30;
  const cutoff = nowMs - days * DAY_MS;
  return scans.filter((scan) => scanTime(scan) >= cutoff);
}

function describeChange(delta) {
  if (delta === null) return null;
  if (delta === 0) return "No score change";
  return `${delta > 0 ? "+" : ""}${delta} pts`;
}

/* ------------------------------------------------------------------------- */
/* Posture gauge                                                             */
/* ------------------------------------------------------------------------- */

export function renderPostureGauge(container, scan, site, previousScan = null, options = {}) {
  clear(container);

  if (!site) {
    container.appendChild(
      el("div", { className: "gauge-empty" }, [
        buildEmptyRingSvg("—", "Select a Website"),
        el("p", {
          className: "placeholder-note",
          text: "Select a target from the header selector or Website Inventory to inspect its posture score.",
        }),
      ])
    );
    return;
  }

  if (!scan) {
    container.appendChild(
      el("div", { className: "gauge-empty" }, [
        buildEmptyRingSvg("—", "No Scans Yet"),
        el("p", {
          className: "placeholder-note",
          text: `${site.name} has no persisted scan executions yet.`,
        }),
      ])
    );
    return;
  }

  const isScored = isScoredScan(scan);
  const variant = postureVariant(scan);
  const scoreValue = isScored ? Math.max(0, Math.min(100, scan.posture_score)) : null;

  let delta = null;
  if (isScored && isScoredScan(previousScan)) {
    delta = scan.posture_score - previousScan.posture_score;
  }

  const finalOffset = isScored
    ? GAUGE_CIRCUMFERENCE * (1 - scoreValue / 100)
    : GAUGE_CIRCUMFERENCE;
  const signature = `${site.id}:${scan.id}:${isScored ? scoreValue : "unscored"}:${
    delta === null ? "n" : delta
  }`;
  const shouldAnimate = signature !== lastGaugeSignature && !prefersReducedMotion();
  lastGaugeSignature = signature;

  const svgChildren = [
    svgEl("circle", {
      class: "gauge-track",
      cx: "80",
      cy: "80",
      r: String(GAUGE_RADIUS),
    }),
    svgEl("circle", {
      class: "gauge-ring-glow",
      cx: "80",
      cy: "80",
      r: "50",
    }),
  ];

  let progressCircle = null;
  if (isScored) {
    progressCircle = svgEl("circle", {
      class: `gauge-progress gauge-arc-${variant}`,
      cx: "80",
      cy: "80",
      r: String(GAUGE_RADIUS),
      "stroke-dasharray": GAUGE_CIRCUMFERENCE.toFixed(2),
      // Start at the top of the arc so the entrance fills from 0 to the real score.
      "stroke-dashoffset": GAUGE_CIRCUMFERENCE.toFixed(2),
      "data-arc-init": "true",
      transform: "rotate(-90 80 80)",
    });
    svgChildren.push(progressCircle);
  } else {
    svgChildren.push(
      svgEl("circle", {
        class: "gauge-dashed",
        cx: "80",
        cy: "80",
        r: "48",
      })
    );
  }

  const ringSvg = svgEl(
    "svg",
    {
      class: "gauge-ring-svg",
      viewBox: "0 0 160 160",
      "aria-hidden": "true",
    },
    svgChildren
  );

  const scoreNode = el("span", {
    className: isScored
      ? `gauge-score-number gauge-text-${variant}`
      : "gauge-score-unscored",
    text: isScored ? (shouldAnimate ? "0" : String(scoreValue)) : "Unscored",
  });

  const centerReadout = el("div", { className: "gauge-center" }, [
    scoreNode,
    el("span", {
      className: "gauge-subtext",
      text: isScored ? scan.posture_status : scan.status.toUpperCase(),
    }),
    isScored && delta !== null
      ? el("span", {
          className:
            delta > 0
              ? "gauge-delta is-up"
              : delta < 0
                ? "gauge-delta is-down"
                : "gauge-delta is-flat",
          text: describeChange(delta),
        })
      : null,
  ]);

  const gaugeWrap = el(
    "div",
    {
      className: "gauge-skeleton",
      attrs: {
        role: "img",
        "aria-label": isScored
          ? `${site.name} posture score ${scoreValue} out of 100 (${scan.posture_status})${
              delta === null ? "" : `, ${describeChange(delta)} since the previous scored scan`
            }`
          : `${site.name} scan #${scan.id} is Unscored (${scan.status})`,
      },
    },
    [ringSvg, centerReadout]
  );

  const coverage = scan.coverage || {};
  const totalReq =
    typeof coverage.total_requested_checks === "number"
      ? coverage.total_requested_checks
      : (scan.requested_checks || []).length;
  const completedCount = scan.completed_checks_count || 0;
  const failedIds = coverage.failed_check_ids || [];
  const skippedIds = coverage.skipped_check_ids || [];

  const newestScan = options.newestScan || null;
  const newestIsUnscored =
    isScored && newestScan && newestScan.id !== scan.id && !isScoredScan(newestScan);

  const metaBadges = el("div", { className: "gauge-meta-badges" }, [
    statusBadge(
      `Scan #${scan.id} · ${completedCount}/${totalReq} checks`,
      isScored ? "ok" : "warn"
    ),
    newestIsUnscored
      ? statusBadge(`Newest scan #${newestScan.id} unscored`, "neutral")
      : null,
    scan.has_critical_findings
      ? statusBadge(`${scan.critical_finding_count} Critical`, "critical")
      : null,
    isScored && delta === null
      ? statusBadge("Baseline scan", "neutral")
      : isScored
        ? statusBadge("vs previous scan", "neutral")
        : null,
  ]);

  const details = el("p", {
    className: "gauge-detail-note",
    text: isScored
      ? `Latest complete-coverage score, verified on ${formatUtc(
          scan.finished_at || scan.queued_at
        )}.`
      : `Unscored: incomplete coverage (${failedIds.length} failed, ${skippedIds.length} skipped). Partial or failed scans never produce a clean score.`,
  });

  const coverageRow =
    totalReq > 0
      ? el("div", { className: "gauge-coverage-row" }, [
          buildCoverageStat("Completed", completedCount, "ok"),
          buildCoverageStat("Failed", failedIds.length, failedIds.length ? "crit" : "neutral"),
          buildCoverageStat("Skipped", skippedIds.length, skippedIds.length ? "warn" : "neutral"),
        ])
      : null;

  container.appendChild(
    el("div", { className: "gauge-rendered-wrap" }, [
      gaugeWrap,
      metaBadges,
      details,
      coverageRow,
    ])
  );

  if (isScored) {
    if (shouldAnimate) {
      animateNumber(scoreNode, scoreValue, {
        duration: GAUGE_FILL_MS,
        format: (value) => String(Math.round(value)),
      });
      nextFrame(() => {
        if (progressCircle && progressCircle.isConnected) {
          // Remove the init flag so the CSS no longer pins the offset at init value.
          // The JS-set finalOffset now becomes the tracked value and CSS transitions it.
          progressCircle.removeAttribute("data-arc-init");
          progressCircle.setAttribute("stroke-dashoffset", finalOffset.toFixed(2));
        }
      });
    } else if (progressCircle) {
      // Reduced motion (or a non-animated render) must not retain the CSS
      // empty-arc pin; otherwise the final offset is visually overridden.
      progressCircle.removeAttribute("data-arc-init");
      progressCircle.setAttribute("stroke-dashoffset", finalOffset.toFixed(2));
    }
  }
}

function buildCoverageStat(label, value, variant) {
  return el("div", { className: `gauge-coverage-stat is-${variant}` }, [
    el("span", { className: "gauge-coverage-value", text: String(value) }),
    el("span", { className: "gauge-coverage-label", text: label }),
  ]);
}

function buildEmptyRingSvg(centerText, subText) {
  const svg = svgEl(
    "svg",
    {
      class: "gauge-ring-svg",
      viewBox: "0 0 160 160",
      "aria-hidden": "true",
    },
    [
      svgEl("circle", {
        class: "gauge-track",
        cx: "80",
        cy: "80",
        r: String(GAUGE_RADIUS),
      }),
      svgEl("circle", {
        class: "gauge-dashed",
        cx: "80",
        cy: "80",
        r: "48",
      }),
    ]
  );

  return el("div", { className: "gauge-skeleton" }, [
    svg,
    el("div", { className: "gauge-center" }, [
      el("span", { className: "gauge-score-text", text: centerText }),
      el("span", { className: "gauge-status-text", text: subText }),
    ]),
  ]);
}

/* ------------------------------------------------------------------------- */
/* Severity donut + legend                                                   */
/* ------------------------------------------------------------------------- */

export function renderSeverityDistribution(container, counts, scopeLabel) {
  clear(container);

  const normalized = {};
  let total = 0;
  let maxCount = 0;
  for (const sev of SEVERITY_ORDER) {
    const val = Number(counts && counts[sev]) || 0;
    normalized[sev] = val;
    total += val;
    if (val > maxCount) {
      maxCount = val;
    }
  }

  const signature = `${scopeLabel}:${SEVERITY_ORDER.map((sev) => normalized[sev]).join(":")}`;
  const shouldAnimate = signature !== lastSeveritySignature && !prefersReducedMotion();
  lastSeveritySignature = signature;

  const donutSize = 188;
  const center = donutSize / 2;
  const radius = 63;
  const strokeWidth = 17;
  const donutChildren = [];
  const segments = [];

  if (total > 0) {
    let cursor = 0;
    for (const sev of SEVERITY_ORDER) {
      const count = normalized[sev];
      if (count === 0) continue;
      const share = (count / total) * 100;
      const dash = Math.max(0.8, share - 1.4);
      const seg = svgEl("circle", {
        class: `donut-segment donut-seg-${sev}`,
        cx: String(center),
        cy: String(center),
        r: String(radius),
        "stroke-width": String(strokeWidth),
        pathLength: "100",
        "stroke-dasharray": `${dash.toFixed(2)} ${(100 - dash).toFixed(2)}`,
        // Animation starts with an empty arc at zero length; CSS fills it to -cursor.
        "stroke-dashoffset": shouldAnimate ? NO_ANIMATION : String(-cursor),
        transform: `rotate(-90 ${center} ${center})`,
      });
      const group = svgEl(
        "g",
        {
          class: "donut-segment-group",
          tabindex: "0",
          role: "img",
          "aria-label": `${SEVERITY_LABELS[sev]}: ${count} open finding${
            count === 1 ? "" : "s"
          } (${Math.round(share)}%)`,
        },
        [seg]
      );
      seg.__cursor = cursor;
      segments.push({ sev, group, node: seg, dash });
      donutChildren.push(group);
      cursor += share;
    }
  } else {
    donutChildren.push(
      svgEl("circle", {
        class: "donut-empty-ring",
        cx: String(center),
        cy: String(center),
        r: String(radius),
        "stroke-width": String(strokeWidth),
      })
    );
  }

  const donutSvg = svgEl(
    "svg",
    {
      class: "donut-svg",
      viewBox: `0 0 ${donutSize} ${donutSize}`,
      role: "group",
      "aria-label": `Severity donut chart (${scopeLabel}), ${total} open findings`,
    },
    donutChildren
  );

  const donutCenter = el("div", { className: "donut-center" }, [
    el("span", { className: "donut-total", text: String(total) }),
    el("span", { className: "donut-caption", text: total === 1 ? "Open finding" : "Open findings" }),
  ]);

  const donutWrap = el(
    "div",
    {
      className:
        total > 0
          ? shouldAnimate
            ? "donut-wrap is-entering"
            : "donut-wrap"
          : "donut-wrap is-empty",
    },
    [donutSvg, donutCenter]
  );

  const list = el("ul", {
    className: "severity-list severity-legend",
    attrs: { "aria-label": `Severity distribution (${scopeLabel})` },
  });
  const pendingBars = [];

  for (const sev of SEVERITY_ORDER) {
    const count = normalized[sev];
    const targetWidth = maxCount > 0 ? Math.max(4, Math.round((count / maxCount) * 200)) : 0;
    const shareText = total > 0 ? `${Math.round((count / total) * 100)}%` : "0%";

    const barSvg = svgEl(
      "svg",
      {
        class: "sev-svg-track",
        viewBox: "0 0 200 10",
        preserveAspectRatio: "none",
        "aria-hidden": "true",
        "data-sev-bar": "true",
      },
      [
        svgEl("rect", {
          class: "sev-svg-bg",
          x: "0",
          y: "0",
          width: "200",
          height: "10",
          rx: "5",
        }),
        targetWidth > 0
          ? svgEl("rect", {
              class: `sev-svg-fill sev-fill-${sev}`,
              x: "0",
              y: "0",
              width: "0",
              height: "10",
              rx: "5",
            })
          : null,
      ]
    );

    if (targetWidth > 0) {
      const fillRect = barSvg.childNodes[1];
      if (fillRect) {
        pendingBars.push({ node: fillRect, width: targetWidth });
      }
    }

    const row = el(
      "li",
      {
        className: "severity-row-live",
        attrs: {
          tabindex: "0",
          "data-severity": sev,
          "aria-label": `${SEVERITY_LABELS[sev]}: ${count} open finding${
            count === 1 ? "" : "s"
          }, ${shareText} of ${total}`,
        },
      },
      [
        el("span", { className: "sev-label" }, [
          el("span", {
            className: `sev-dot sev-${sev === "informational" ? "info" : sev}`,
            attrs: { "aria-hidden": "true" },
          }),
          SEVERITY_LABELS[sev],
        ]),
        barSvg,
        el("span", {
          className: "sev-count-live",
          text: `${count} (${shareText})`,
        }),
      ]
    );

    const highlight = () => {
      for (const seg of segments) {
        seg.group.classList.toggle("is-active", seg.sev === sev);
      }
    };
    const clearHighlight = () => {
      for (const seg of segments) {
        seg.group.classList.remove("is-active");
      }
    };
    row.addEventListener("mouseenter", highlight);
    row.addEventListener("mouseleave", clearHighlight);
    row.addEventListener("focus", highlight);
    row.addEventListener("blur", clearHighlight);

    list.appendChild(row);
  }

  const footer = el("p", {
    className: "placeholder-note severity-footer",
    text: `${total} total open finding${total === 1 ? "" : "s"} · Scope: ${scopeLabel}`,
  });

  container.appendChild(donutWrap);
  container.appendChild(list);
  container.appendChild(footer);

  // Every severity bar grows from its baseline in the same entrance window as the donut.
  if (shouldAnimate) {
    nextFrame(() => {
      for (const item of pendingBars) {
        if (!item.node.isConnected) continue;
        item.node.style.transitionDuration = `${BAR_FILL_MS}ms`;
        item.node.setAttribute("width", String(item.width));
      }
      // Reveal each donut segment in cumulative order: CSS transitions the
      // stroke-dashoffset from 0 to -cursor so each arc fills clockwise.
      for (const seg of segments) {
        if (!seg.node.isConnected) continue;
        seg.node.setAttribute("stroke-dashoffset", String(-seg.__cursor));
      }
    });
  } else {
    for (const item of pendingBars) {
      item.node.setAttribute("width", String(item.width));
    }
    for (const seg of segments) {
      seg.node.setAttribute("stroke-dashoffset", String(-seg.__cursor));
    }
  }
}

/* ------------------------------------------------------------------------- */
/* Posture trend                                                             */
/* ------------------------------------------------------------------------- */

/** Monotone cubic interpolation keeps the area smooth without overshooting. */
function buildSmoothPath(points) {
  const n = points.length;
  if (n === 0) return "";
  if (n === 1) return `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  if (n === 2) {
    return `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)} L ${points[1].x.toFixed(
      1
    )} ${points[1].y.toFixed(1)}`;
  }

  const dx = [];
  const slope = [];
  for (let i = 0; i < n - 1; i += 1) {
    dx[i] = points[i + 1].x - points[i].x;
    slope[i] = dx[i] === 0 ? 0 : (points[i + 1].y - points[i].y) / dx[i];
  }

  const m = new Array(n);
  m[0] = slope[0];
  m[n - 1] = slope[n - 2];
  for (let i = 1; i < n - 1; i += 1) {
    m[i] = slope[i - 1] * slope[i] <= 0 ? 0 : (slope[i - 1] + slope[i]) / 2;
  }
  for (let i = 0; i < n - 1; i += 1) {
    if (slope[i] === 0) {
      m[i] = 0;
      m[i + 1] = 0;
      continue;
    }
    const a = m[i] / slope[i];
    const b = m[i + 1] / slope[i];
    const h = Math.hypot(a, b);
    if (h > 3) {
      const t = 3 / h;
      m[i] = t * a * slope[i];
      m[i + 1] = t * b * slope[i];
    }
  }

  let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 0; i < n - 1; i += 1) {
    const c1x = points[i].x + dx[i] / 3;
    const c1y = points[i].y + (m[i] * dx[i]) / 3;
    const c2x = points[i + 1].x - dx[i] / 3;
    const c2y = points[i + 1].y - (m[i + 1] * dx[i]) / 3;
    d += ` C ${c1x.toFixed(1)} ${c1y.toFixed(1)}, ${c2x.toFixed(1)} ${c2y.toFixed(
      1
    )}, ${points[i + 1].x.toFixed(1)} ${points[i + 1].y.toFixed(1)}`;
  }
  return d;
}

function buildTrendTooltip(width, height) {
  const group = svgEl("g", { class: "trend-tip" }, [
    svgEl("rect", {
      class: "trend-tip-bg",
      x: "0",
      y: "0",
      width: "220",
      height: "88",
      rx: "8",
    }),
    svgEl("text", { class: "trend-tip-head", x: "12", y: "20" }),
    svgEl("text", { class: "trend-tip-score", x: "12", y: "42" }),
    svgEl("text", { class: "trend-tip-meta", x: "12", y: "60" }),
    svgEl("text", { class: "trend-tip-delta", x: "12", y: "77" }),
  ]);
  group.setAttribute("aria-hidden", "true");
  return group;
}

function trendTooltipLines(point, previousScored) {
  const scan = point.scan;
  const when = formatUtc(scan.finished_at || scan.queued_at);
  const req = (scan.requested_checks || []).length;
  const delta =
    point.isScored && previousScored && isScoredScan(previousScored)
      ? scan.posture_score - previousScored.posture_score
      : null;
  return {
    head: `Scan #${scan.id} · ${when}`,
    score: point.isScored
      ? `${scan.posture_score}/100 · ${scan.posture_status}`
      : `Unscored · ${scan.status}`,
    meta: `${scan.completed_checks_count}/${req} checks · ${scan.trigger_source || "scan"}`,
    delta:
      delta === null
        ? point.isScored
          ? "First scored scan in range"
          : "Incomplete coverage"
        : `${describeChange(delta)} vs previous scored scan`,
  };
}

export function renderPostureTrendChart(container, scans, site) {
  clear(container);

  if (!site) {
    container.appendChild(
      el("div", { className: "trend-empty-msg" }, [
        el("strong", { text: "No Website Selected" }),
        el("span", {
          text: "Select a website to view its chronological security posture history.",
        }),
      ])
    );
    return;
  }

  if (!scans || scans.length === 0) {
    container.appendChild(
      el("div", { className: "trend-empty-msg" }, [
        el("strong", { text: "No Scans In This Range" }),
        el("span", {
          text: `Trigger a Basic Scan for ${site.name}, or widen the time range, to start tracking posture history.`,
        }),
      ])
    );
    return;
  }

  // API returns newest-first; sort chronologically oldest -> newest.
  const ordered = [...scans]
    .sort((a, b) => {
      const ta = scanTime(a);
      const tb = scanTime(b);
      if (ta !== tb) return ta - tb;
      return a.id - b.id;
    })
    .slice(-TREND_MAX_POINTS);

  const signature = `${site.id}:${ordered
    .map((scan) => `${scan.id}:${scan.posture_score === null ? "u" : scan.posture_score}`)
    .join(",")}`;
  const shouldAnimate = signature !== lastTrendSignature && !prefersReducedMotion();
  lastTrendSignature = signature;

  const width = 780;
  const height = 300;
  const padLeft = 46;
  const padRight = 18;
  const padTop = 16;
  const scoreBottom = 232;
  const unscoredY = 262;
  const plotW = width - padLeft - padRight;
  const plotH = scoreBottom - padTop;

  const svgChildren = [
    svgEl("defs", {}, [
      svgEl(
        "linearGradient",
        { id: "trend-area-gradient", x1: "0", y1: "0", x2: "0", y2: "1" },
        [
          svgEl("stop", {
            offset: "0%",
            "stop-color": "#7aa7e8",
            "stop-opacity": "0.32",
          }),
          svgEl("stop", {
            offset: "100%",
            "stop-color": "#7aa7e8",
            "stop-opacity": "0.01",
          }),
        ]
      ),
    ]),
  ];

  for (const tick of [100, 75, 50, 25, 0]) {
    const y = padTop + ((100 - tick) / 100) * plotH;
    svgChildren.push(
      svgEl("line", {
        class: tick === 0 ? "trend-axis-zero" : "trend-grid-line",
        x1: String(padLeft),
        y1: y.toFixed(1),
        x2: String(width - padRight),
        y2: y.toFixed(1),
      })
    );
    svgChildren.push(
      svgEl(
        "text",
        {
          class: "trend-axis-label",
          x: String(padLeft - 10),
          y: (y + 3.5).toFixed(1),
          "text-anchor": "end",
        },
        [document.createTextNode(String(tick))]
      )
    );
  }

  svgChildren.push(
    svgEl(
      "text",
      {
        class: "trend-axis-label trend-unscored-label",
        x: String(padLeft - 10),
        y: String(unscoredY + 3.5),
        "text-anchor": "end",
      },
      [document.createTextNode("N/A")]
    )
  );
  svgChildren.push(
    svgEl("line", {
      class: "trend-unscored-lane",
      x1: String(padLeft),
      y1: String(unscoredY),
      x2: String(width - padRight),
      y2: String(unscoredY),
    })
  );

  const count = ordered.length;
  const coords = ordered.map((scan, index) => {
    const x =
      count === 1 ? padLeft + plotW / 2 : padLeft + (index / (count - 1)) * plotW;
    const scored = isScoredScan(scan);
    const y = scored ? padTop + ((100 - scan.posture_score) / 100) * plotH : unscoredY;
    return { scan, x, y, isScored: scored, index };
  });

  // Smooth segments connect consecutive scored scans only; Unscored scans break the line.
  let segment = [];
  const flushSegment = () => {
    if (segment.length >= 2) {
      const linePath = buildSmoothPath(segment);
      const areaPath = `${linePath} L ${segment[segment.length - 1].x.toFixed(
        1
      )} ${scoreBottom} L ${segment[0].x.toFixed(1)} ${scoreBottom} Z`;
      svgChildren.push(
        svgEl("path", {
          class: shouldAnimate
            ? "trend-area-fill trend-area-reveal"
            : "trend-area-fill",
          d: areaPath,
          fill: "url(#trend-area-gradient)",
        })
      );
      svgChildren.push(
        svgEl("path", {
          class: shouldAnimate
            ? "trend-line-stroke trend-line-draw"
            : "trend-line-stroke",
          d: linePath,
          pathLength: "1",
        })
      );
    }
    segment = [];
  };
  for (const pt of coords) {
    if (pt.isScored) segment.push(pt);
    else flushSegment();
  }
  flushSegment();

  const scoredCoords = coords.filter((pt) => pt.isScored);
  const firstScored = scoredCoords[0] || null;
  const lastScored = scoredCoords[scoredCoords.length - 1] || null;
  const totalDelta =
    firstScored && lastScored && scoredCoords.length > 1
      ? lastScored.scan.posture_score - firstScored.scan.posture_score
      : null;

  const readout = el("div", {
    className: "trend-readout",
    text: describeTrendPoint(ordered[ordered.length - 1]),
    attrs: { "aria-live": "polite" },
  });

  const tickLabelsByIndex = buildTrendAxisLabels(coords);

  const allGroups = [];
  const annotation = {
    crosshair: svgEl("line", {
      class: "trend-crosshair",
      x1: "0",
      y1: String(padTop),
      x2: "0",
      y2: String(unscoredY + 8),
    }),
    tip: buildTrendTooltip(width, height),
  };
  const tipTexts = annotation.tip.querySelectorAll("text");

  const activatePoint = (index, pinned) => {
    const pt = coords[index];
    if (!pt) return;
    for (const group of allGroups) {
      group.classList.toggle("is-active-point", Number(group.dataset.index) === index);
    }
    readout.textContent = describeTrendPoint(pt.scan);
    const previous = scoredCoords
      .filter((item) => item.index < index)
      .slice(-1)[0];
    const lines = trendTooltipLines(pt, previous ? previous.scan : null);
    tipTexts[0].textContent = lines.head;
    tipTexts[1].textContent = lines.score;
    tipTexts[2].textContent = lines.meta;
    tipTexts[3].textContent = lines.delta;
    tipTexts[3].setAttribute(
      "class",
      `trend-tip-delta${
        pt.isScored && previous ? " is-delta" : ""
      }`
    );

    const tipW = 220;
    const tipH = 88;
    const tipX = pt.x + tipW + 16 > width - padRight ? pt.x - tipW - 12 : pt.x + 12;
    const tipY = Math.max(8, Math.min(pt.y - tipH / 2, height - tipH - 12));
    annotation.tip.setAttribute("transform", `translate(${tipX.toFixed(1)} ${tipY.toFixed(1)})`);
    annotation.tip.classList.add("is-visible");
    annotation.crosshair.setAttribute("x1", pt.x.toFixed(1));
    annotation.crosshair.setAttribute("x2", pt.x.toFixed(1));
    annotation.crosshair.classList.add("is-visible");
    if (pinned) {
      annotation.crosshair.classList.add("is-pinned");
    }
  };

  const clearActive = () => {
    annotation.tip.classList.remove("is-visible");
    annotation.crosshair.classList.remove("is-visible", "is-pinned");
    for (const group of allGroups) {
      group.classList.remove("is-active-point");
    }
    const latest = coords[coords.length - 1];
    readout.textContent = describeTrendPoint(latest.scan);
  };

  coords.forEach((pt, idx) => {
    if (tickLabelsByIndex.has(idx)) {
      svgChildren.push(
        svgEl(
          "text",
          {
            class: "trend-axis-label",
            x: pt.x.toFixed(1),
            y: String(height - 8),
            "text-anchor":
              idx === 0 && count > 1
                ? "start"
                : idx === count - 1 && count > 1
                  ? "end"
                  : "middle",
          },
          [document.createTextNode(tickLabelsByIndex.get(idx))]
        )
      );
    }

    const description = describeTrendPoint(pt.scan);
    const hitArea = svgEl("circle", {
      class: "trend-point-hit",
      cx: pt.x.toFixed(1),
      cy: pt.y.toFixed(1),
      r: "12",
    });

    let shape;
    if (pt.isScored) {
      shape = svgEl("circle", {
        class: `trend-point trend-point-${postureVariant(pt.scan)}`,
        cx: pt.x.toFixed(1),
        cy: pt.y.toFixed(1),
        r: "4.5",
        "data-reveal-reason": shouldAnimate ? POINT_REVEAL_REASON : "none",
      });
    } else {
      const s = 5;
      const d = `M ${pt.x.toFixed(1)} ${(pt.y - s).toFixed(1)} L ${(pt.x + s).toFixed(
        1
      )} ${pt.y.toFixed(1)} L ${pt.x.toFixed(1)} ${(pt.y + s).toFixed(1)} L ${(
        pt.x - s
      ).toFixed(1)} ${pt.y.toFixed(1)} Z`;
      shape = svgEl("path", { class: "trend-point-unscored", d });
    }

    const group = svgEl(
      "g",
      {
        class: pt.isScored
          ? "trend-point-group"
          : "trend-point-group trend-point-group-unscored",
        tabindex: "0",
        role: "button",
        "aria-label": description,
        "data-scan-id": String(pt.scan.id),
        "data-index": String(idx),
        "data-point-delay": String(shouldAnimate ? idx * STAGGER_STEP_MS : 0),
        "data-reveal-reason": shouldAnimate ? POINT_REVEAL_REASON : "none",
        "data-point-order": String(idx),
      },
      [hitArea, shape]
    );

    group.addEventListener("mouseenter", () => activatePoint(idx, false));
    group.addEventListener("focus", () => activatePoint(idx, false));
    group.addEventListener("blur", clearActive);
    group.addEventListener("click", () => activatePoint(idx, true));
    group.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        activatePoint(idx, true);
      } else if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
        const next = event.key === "ArrowRight" ? idx + 1 : idx - 1;
        if (next >= 0 && next < allGroups.length) {
          event.preventDefault();
          allGroups[next].focus();
        }
      } else if (event.key === "Escape") {
        clearActive();
      }
    });

    allGroups.push(group);
    svgChildren.push(group);
  });

  // Pointer capture layer: hover anywhere on the plot snaps to the nearest scan.
  const capture = svgEl("rect", {
    class: "trend-hover-capture",
    x: String(padLeft),
    y: String(padTop),
    width: String(plotW),
    height: String(unscoredY - padTop + 10),
    "aria-hidden": "true",
  });
  svgChildren.push(annotation.crosshair, annotation.tip, capture);

  const svg = svgEl(
    "svg",
    {
      class: "trend-svg",
      viewBox: `0 0 ${width} ${height}`,
      role: "group",
      "aria-label": `Historical posture trend for ${site.name} (${ordered.length} scans)`,
    },
    svgChildren
  );

  const nearestIndex = (clientX) => {
    const rect = svg.getBoundingClientRect();
    if (!rect.width) return coords.length - 1;
    const localX = ((clientX - rect.left) / rect.width) * width;
    let best = 0;
    let bestDist = Infinity;
    coords.forEach((pt, idx) => {
      const dist = Math.abs(pt.x - localX);
      if (dist < bestDist) {
        bestDist = dist;
        best = idx;
      }
    });
    return best;
  };

  capture.addEventListener("mousemove", (event) => {
    activatePoint(nearestIndex(event.clientX), false);
  });
  capture.addEventListener("mouseleave", clearActive);
  capture.addEventListener("click", (event) => {
    activatePoint(nearestIndex(event.clientX), true);
  });

  if (allGroups.length > 0) {
    allGroups[allGroups.length - 1].classList.add("is-active-point");
  }
  if (shouldAnimate) {
    window.setTimeout(() => {
      for (const group of allGroups) {
        if (group.isConnected) group.classList.remove("is-revealing");
      }
    }, LINE_DRAW_MS + allGroups.length * STAGGER_STEP_MS);
  }

  const legend = el("div", { className: "trend-legend" }, [
    el("span", { className: "legend-item" }, [
      el("span", { className: "legend-swatch legend-scored", attrs: { "aria-hidden": "true" } }),
      "Scored Complete Scan",
    ]),
    el("span", { className: "legend-item" }, [
      el("span", { className: "legend-swatch legend-unscored", attrs: { "aria-hidden": "true" } }),
      "Unscored / Incomplete Coverage",
    ]),
  ]);

  const changeChip =
    totalDelta === null
      ? null
      : el("span", {
          className:
            totalDelta > 0
              ? "trend-change is-up"
              : totalDelta < 0
                ? "trend-change is-down"
                : "trend-change is-flat",
          text:
            totalDelta === 0
              ? "No score change in range"
              : `${describeChange(totalDelta)} across ${scoredCoords.length} scored scans`,
        });

  const chartWrap = el(
    "div",
    { className: shouldAnimate ? "trend-chart-wrap is-entering" : "trend-chart-wrap" },
    [svg]
  );

  container.appendChild(chartWrap);
  container.appendChild(
    el("p", {
      className: "chart-scroll-hint",
      text: "Scroll the chart sideways to reach every scan.",
    })
  );
  container.appendChild(
    el("div", { className: "trend-footer" }, [
      el("div", { className: "trend-footer-line" }, [readout, changeChip]),
      legend,
    ])
  );

  if (scoredCoords.length > 0) {
    const values = scoredCoords.map((pt) => pt.scan.posture_score);
    const best = Math.max(...values);
    const worst = Math.min(...values);
    const average = Math.round(values.reduce((sum, value) => sum + value, 0) / values.length);
    container.appendChild(
      el("div", { className: "trend-stats", attrs: { "aria-label": "Posture trend summary" } }, [
        buildTrendStat("Best", best),
        buildTrendStat("Average", average),
        buildTrendStat("Lowest", worst),
      ])
    );
  }
}

function buildTrendStat(label, value) {
  return el("div", { className: "trend-stat" }, [
    el("span", { className: "trend-stat-value", text: String(value) }),
    el("span", { className: "trend-stat-label", text: label }),
  ]);
}

function buildTrendAxisLabels(coords) {
  const count = coords.length;
  const chosen = [];
  if (count === 1) {
    chosen.push(0);
  } else if (count >= 2) {
    const lastIdx = count - 1;
    chosen.push(0);
    const mid = Math.round(lastIdx / 2);
    if (
      mid > 0 &&
      mid < lastIdx &&
      coords[mid].x - coords[0].x >= 96 &&
      coords[lastIdx].x - coords[mid].x >= 96
    ) {
      chosen.push(mid);
    }
    if (coords[lastIdx].x - coords[chosen[chosen.length - 1]].x >= 72) {
      chosen.push(lastIdx);
    }
  }

  const rawByIdx = new Map();
  const minuteCounts = new Map();
  for (const idx of chosen) {
    const label = formatShortUtc(coords[idx].scan.finished_at || coords[idx].scan.queued_at);
    rawByIdx.set(idx, label);
    minuteCounts.set(label, (minuteCounts.get(label) || 0) + 1);
  }

  const secByIdx = new Map();
  const secCounts = new Map();
  for (const idx of chosen) {
    const baseLabel = rawByIdx.get(idx);
    const upgraded =
      minuteCounts.get(baseLabel) > 1
        ? formatShortUtcWithSeconds(coords[idx].scan.finished_at || coords[idx].scan.queued_at)
        : baseLabel;
    secByIdx.set(idx, upgraded);
    secCounts.set(upgraded, (secCounts.get(upgraded) || 0) + 1);
  }

  const finalMap = new Map();
  for (const idx of chosen) {
    const text = secByIdx.get(idx);
    finalMap.set(
      idx,
      secCounts.get(text) > 1 ? `${text} (#${coords[idx].scan.id})` : text
    );
  }
  return finalMap;
}

function describeTrendPoint(scan) {
  const ts = formatUtc(scan.finished_at || scan.queued_at);
  const req = (scan.requested_checks || []).length;
  const scoreText = isScoredScan(scan)
    ? `${scan.posture_score}/100 (${scan.posture_status})`
    : "Unscored";
  return `Scan #${scan.id} · ${ts} · ${scan.status} · ${scoreText} · ${scan.completed_checks_count}/${req} checks`;
}

/* ------------------------------------------------------------------------- */
/* Scan activity timeline                                                    */
/* ------------------------------------------------------------------------- */

function scanOutcome(scan) {
  switch (scan.status) {
    case "completed":
      return SCAN_OK;
    case "partial":
      return SCAN_WARN;
    case "failed":
    case "aborted":
      return SCAN_CRIT;
    default:
      return "pending";
  }
}

function utcDayKey(ms) {
  const d = new Date(ms);
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}-${String(
    d.getUTCDate()
  ).padStart(2, "0")}`;
}

export function renderScanActivityChart(container, scans, options = {}) {
  clear(container);
  const days = Math.max(3, Math.min(31, Number(options.days) || 14));
  const scopeLabel = options.scopeLabel || "Selected Target";
  const list = Array.isArray(scans) ? scans : [];

  const now = new Date();
  const todayStart = Date.UTC(
    now.getUTCFullYear(),
    now.getUTCMonth(),
    now.getUTCDate()
  );
  const bins = [];
  const byKey = new Map();
  for (let i = days - 1; i >= 0; i -= 1) {
    const start = todayStart - i * DAY_MS;
    const bin = {
      key: utcDayKey(start),
      start,
      ok: 0,
      warn: 0,
      crit: 0,
      pending: 0,
      total: 0,
    };
    bins.push(bin);
    byKey.set(bin.key, bin);
  }

  for (const scan of list) {
    const ts = scanTime(scan);
    if (!ts || ts < bins[0].start) continue;
    const bin = byKey.get(utcDayKey(ts));
    if (!bin) continue;
    const outcome = scanOutcome(scan);
    bin[outcome] += 1;
    bin.total += 1;
  }

  const windowTotal = bins.reduce((sum, bin) => sum + bin.total, 0);
  if (windowTotal === 0) {
    container.appendChild(
      el("div", { className: "trend-empty-msg" }, [
        el("strong", { text: "No Scan Activity In This Window" }),
        el("span", {
          text: `No scans finished in the last ${days} days for ${scopeLabel.toLowerCase()}. Run a scan or open a wider range on the posture trend.`,
        }),
      ])
    );
    return;
  }

  const signature = `${scopeLabel}:${days}:${bins.map((bin) => bin.total).join(",")}`;
  const shouldAnimate = signature !== lastActivitySignature && !prefersReducedMotion();
  lastActivitySignature = signature;

  const width = 780;
  const height = 220;
  const padLeft = 34;
  const padRight = 12;
  const padTop = 14;
  const padBottom = 30;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;
  const maxTotal = Math.max(...bins.map((bin) => bin.total), 1);
  const slot = plotW / bins.length;
  const barW = Math.max(7, Math.min(26, slot * 0.56));

  const children = [];

  const ticks = [0, Math.ceil(maxTotal / 2), maxTotal];
  for (const tick of ticks) {
    const y = padTop + plotH - (tick / maxTotal) * plotH;
    children.push(
      svgEl("line", {
        class: tick === 0 ? "trend-axis-zero" : "trend-grid-line",
        x1: String(padLeft),
        y1: y.toFixed(1),
        x2: String(width - padRight),
        y2: y.toFixed(1),
      })
    );
    children.push(
      svgEl(
        "text",
        { class: "trend-axis-label", x: String(padLeft - 8), y: (y + 3.5).toFixed(1), "text-anchor": "end" },
        [document.createTextNode(String(tick))]
      )
    );
  }

  const labelEvery = Math.ceil(days / 7);
  const pendingRects = [];

  bins.forEach((bin, index) => {
    const cx = padLeft + slot * index + slot / 2;
    const x = cx - barW / 2;
    let cursor = padTop + plotH;
    const stack = [
      { key: "ok", cls: "act-seg-ok", count: bin.ok },
      { key: "warn", cls: "act-seg-warn", count: bin.warn },
      { key: "crit", cls: "act-seg-crit", count: bin.crit },
      { key: "pending", cls: "act-seg-pending", count: bin.pending },
    ];
    for (const part of stack) {
      if (part.count === 0) continue;
      const h = (part.count / maxTotal) * plotH;
      cursor -= h;
      const rect = svgEl("rect", {
        class: `act-seg ${part.cls}`,
        x: x.toFixed(1),
        // Bars rise from the baseline in the entrance window.
        y: String(padTop + plotH),
        width: barW.toFixed(1),
        height: "0",
        rx: "3",
      });
      pendingRects.push({ node: rect, y: cursor, h });
      children.push(rect);
    }

    const label = new Date(bin.start);
    if (index === 0 || index === bins.length - 1 || index % labelEvery === 0) {
      children.push(
        svgEl(
          "text",
          {
            class: "trend-axis-label",
            x: cx.toFixed(1),
            y: String(height - 8),
            "text-anchor": index === 0 ? "start" : index === bins.length - 1 ? "end" : "middle",
          },
          [
            document.createTextNode(
              `${String(label.getUTCMonth() + 1).padStart(2, "0")}-${String(
                label.getUTCDate()
              ).padStart(2, "0")}`
            ),
          ]
        )
      );
    }

    const describe = `${bin.key} (UTC) · ${bin.ok} completed · ${bin.warn} partial · ${bin.crit} failed · ${bin.pending} pending`;
    const hit = svgEl(
      "g",
      { class: "activity-bar-group", tabindex: "0", role: "img", "aria-label": describe },
      [
        svgEl("rect", {
          class: "activity-hover",
          x: (cx - slot / 2).toFixed(1),
          y: String(padTop),
          width: slot.toFixed(1),
          height: String(plotH),
          rx: "4",
        }),
        svgEl("title", {}, [document.createTextNode(describe)]),
      ]
    );
    children.push(hit);
  });

  const svg = svgEl(
    "svg",
    {
      class: "activity-svg",
      viewBox: `0 0 ${width} ${height}`,
      role: "group",
      "aria-label": `Scan activity over the last ${days} days (${windowTotal} scans)`,
    },
    children
  );

  const legend = el("div", { className: "trend-legend activity-legend" }, [
    el("span", { className: "legend-item" }, [
      el("span", { className: "legend-swatch act-swatch-ok", attrs: { "aria-hidden": "true" } }),
      "Completed",
    ]),
    el("span", { className: "legend-item" }, [
      el("span", { className: "legend-swatch act-swatch-warn", attrs: { "aria-hidden": "true" } }),
      "Partial",
    ]),
    el("span", { className: "legend-item" }, [
      el("span", { className: "legend-swatch act-swatch-crit", attrs: { "aria-hidden": "true" } }),
      "Failed / Aborted",
    ]),
    el("span", { className: "legend-item" }, [
      el("span", { className: "legend-swatch act-swatch-pending", attrs: { "aria-hidden": "true" } }),
      "Queued / Running",
    ]),
  ]);

  container.appendChild(
    el("div", { className: "activity-chart-wrap" }, [svg])
  );
  container.appendChild(
    el("p", {
      className: "chart-scroll-hint",
      text: "Scroll the chart sideways to reach every day.",
    })
  );
  container.appendChild(
    el("div", { className: "trend-footer" }, [
      el("div", { className: "trend-footer-line" }, [
        el("span", {
          className: "muted-text",
          text: `${windowTotal} scan${windowTotal === 1 ? "" : "s"} in the last ${days} days · ${scopeLabel}`,
        }),
      ]),
      legend,
    ])
  );

  if (pendingRects.length > 0) {
    nextFrame(() => {
      for (const item of pendingRects) {
        if (!item.node.isConnected) continue;
        item.node.setAttribute("y", String(item.y.toFixed(1)));
        item.node.setAttribute("height", String(item.h.toFixed(1)));
      }
    });
  }
}

/* ------------------------------------------------------------------------- */
/* Sparkline                                                                 */
/* ------------------------------------------------------------------------- */

export function createSparkline(scans, options = {}) {
  const width = options.width || 104;
  const height = options.height || 28;
  const scored = [...(scans || [])]
    .sort((a, b) => scanTime(a) - scanTime(b))
    .filter(isScoredScan)
    .slice(-12);

  if (scored.length < 2) {
    return el("span", {
      className: "sparkline-empty",
      text: scored.length === 1 ? "1 scored scan" : "No history",
    });
  }

  const padY = 3;
  const stepX = (width - 6) / (scored.length - 1);
  const points = scored.map((scan, index) => {
    const x = 3 + index * stepX;
    const y = padY + ((100 - scan.posture_score) / 100) * (height - padY * 2);
    return { x, y };
  });
  const path = buildSmoothPath(points);
  const last = points[points.length - 1];
  const delta = scored[scored.length - 1].posture_score - scored[0].posture_score;
  const animate = !prefersReducedMotion();
  const lineClass =
    delta > 0 ? "sparkline-line is-up" : delta < 0 ? "sparkline-line is-down" : "sparkline-line";
  const dotClass =
    delta > 0 ? "sparkline-dot is-up" : delta < 0 ? "sparkline-dot is-down" : "sparkline-dot";
  const dotReason = animate ? POINT_REVEAL_REASON : DOT_VISIBLE;

  return svgEl(
    "svg",
    {
      class: "sparkline",
      viewBox: `0 0 ${width} ${height}`,
      "aria-hidden": "true",
      focusable: "false",
    },
    [
      svgEl("path", {
        class: animate ? "sparkline-line sparkline-draw" : lineClass,
        d: path,
        pathLength: "1",
      }),
      svgEl("circle", {
        class: dotClass,
        cx: last.x.toFixed(1),
        cy: last.y.toFixed(1),
        r: "2.4",
        "data-reveal-reason": dotReason,
      }),
    ]
  );
}
