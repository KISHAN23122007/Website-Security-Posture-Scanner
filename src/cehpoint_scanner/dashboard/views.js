"use strict";

/**
 * Group 6C Phase 2 — Interactive Dashboard Section Renderers.
 * All DOM updates strictly use textContent and safe DOM element builders.
 */

import {
  createSparkline,
  filterScansByRange,
  renderPostureGauge,
  renderPostureTrendChart,
  renderScanActivityChart,
  renderSeverityDistribution,
} from "/static/charts.js";
import {
  CHECK_LABELS,
  SEVERITY_LABELS,
  SEVERITY_ORDER,
  animateNumber,
  applyEntranceClass,
  checkTitle,
  clear,
  createEmptyState,
  createLoadingState,
  createSkeleton,
  el,
  formatUtc,
  isTerminalScanStatus,
  lifecycleVariant,
  postureVariant,
  scanStatusVariant,
  statusBadge,
  verificationVariant,
} from "/static/dom.js";

const BASIC_CHECK_IDS = Object.keys(CHECK_LABELS);

/**
 * Replay a chart's entrance once per tab open: points are hidden until the line
 * has drawn, so they are revealed in reading order after the draw finishes.
 */
export function replayChartAnimations(root) {
  if (!root) return;
  for (const svg of root.querySelectorAll("svg.sparkline")) {
    const path = svg.querySelector("path.sparkline-line");
    const dot = svg.querySelector("circle.sparkline-dot");
    if (path) {
      path.style.animation = "none";
      path.getBoundingClientRect();
      path.style.animation = "";
    }
    if (dot) {
      dot.style.animation = "none";
      dot.getBoundingClientRect();
      dot.style.animation = "";
    }
  }
  // The line draws first; the points then pop in one after another.
  const groups = Array.from(
    root.querySelectorAll('[data-reveal-reason="point-reveal"]')
  );
  groups.forEach((group, index) => {
    window.setTimeout(
      () => {
        if (group.isConnected) group.classList.add("is-revealed");
      },
      1250 + index * 90 + 60
    );
  });
}

function busyButtonAttrs(
  state,
  busyKey,
  { type = "button", idleLabel, busyLabel, baseDisabled = false }
) {
  const isBusy = state.busyActions.has(busyKey);
  return {
    type,
    "data-busy-key": busyKey,
    "data-idle-label": idleLabel,
    "data-busy-label": busyLabel,
    "data-busy-base-disabled": baseDisabled ? "true" : "false",
    "aria-busy": isBusy ? "true" : "false",
    ...(isBusy || baseDisabled ? { disabled: "disabled" } : {}),
  };
}

function copyTextSafe(text, button, defaultLabel = "Copy") {
  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
    return;
  }
  navigator.clipboard.writeText(String(text)).then(
    () => {
      button.textContent = "Copied";
      window.setTimeout(() => {
        button.textContent = defaultLabel;
      }, 1500);
    },
    () => {
      button.textContent = "Copy unavailable";
    }
  );
}

function buildPostureCell(scan) {
  if (!scan) {
    return statusBadge("Never scanned", "neutral");
  }
  if (!scan.is_complete_coverage || scan.posture_score === null) {
    return statusBadge("Unscored", "warn");
  }
  return statusBadge(
    `${scan.posture_score}/100 · ${scan.posture_status}`,
    postureVariant(scan)
  );
}

function buildCoverageCell(scan) {
  if (!scan) {
    return el("span", { className: "muted-text", text: "—" });
  }
  const req = (scan.requested_checks || []).length;
  const parts = [`${scan.completed_checks_count}/${req} complete`];
  if (scan.failed_checks_count > 0) {
    parts.push(`${scan.failed_checks_count} failed`);
  }
  if (scan.skipped_checks_count > 0) {
    parts.push(`${scan.skipped_checks_count} skipped`);
  }
  return el("span", {
    className:
      scan.failed_checks_count > 0 || scan.skipped_checks_count > 0
        ? "coverage-warn-text mono-num"
        : "mono-num",
    text: parts.join(" · "),
  });
}

function buildReportLink(scan, reportUrlFn) {
  if (!scan || !isTerminalScanStatus(scan.status)) {
    return el("span", { className: "muted-text", text: "Pending" });
  }
  return el("a", {
    className: "btn-link",
    text: "Report",
    attrs: {
      href: reportUrlFn(scan.id),
      target: "_blank",
      rel: "noopener noreferrer",
      "aria-label": `Open printable report for scan ${scan.id}`,
    },
  });
}

function makeSiteLookup(sites) {
  const map = new Map();
  for (const s of sites || []) {
    map.set(s.id, s);
  }
  return map;
}

export function renderOverview(state, actions) {
  const kpiRoot = document.getElementById("overview-kpi-strip");
  const gaugeRoot = document.getElementById("overview-gauge-body");
  const severityRoot = document.getElementById("overview-severity-body");
  const activityRoot = document.getElementById("overview-activity-body");
  const trendRoot = document.getElementById("overview-trend-body");
  trendRoot.dataset.chartAnim = "true";
  const alertsRoot = document.getElementById("overview-regressions-body");
  const inventoryRoot = document.getElementById("overview-inventory-body");
  const severityToggleBtn = document.getElementById("overview-severity-scope-btn");

  if (!kpiRoot || !gaugeRoot || !severityRoot || !activityRoot || !trendRoot || !alertsRoot || !inventoryRoot) {
    return;
  }

  const activeSites = (state.sites || []).filter((s) => s.is_active);
  const inactiveCount = (state.sites || []).length - activeSites.length;
  const authorizedCount = activeSites.filter(
    (s) => s.verification_status === "verified"
  ).length;
  const unverifiedCount = activeSites.length - authorizedCount;

  let fleetOpenFindings = 0;
  let fleetCriticalOpen = 0;
  for (const site of activeSites) {
    const siteFindings = state.findingsBySite.get(site.id) || [];
    for (const f of siteFindings) {
      if (f.lifecycle_state !== "resolved") {
        fleetOpenFindings += 1;
        if (f.latest_severity === "critical") {
          fleetCriticalOpen += 1;
        }
      }
    }
  }

  const regressions = state.regressions || [];
  const reappearedEvents = regressions.filter((r) => r.event_type === "reappeared").length;
  const newFindingEvents = regressions.filter((r) => r.event_type === "new_finding").length;

  // 1. Key Security Metrics Strip
  clear(kpiRoot);
  const totalSites = (state.sites || []).length;
  const kpiSignature = `${totalSites}|${authorizedCount}|${fleetOpenFindings}|${regressions.length}`;
  const animateKpis = !state.loadingOverview && state.kpiSignature !== kpiSignature;
  state.kpiSignature = kpiSignature;

  const kpis = [
    {
      label: "Registered Websites",
      tag: "Inventory",
      raw: totalSites,
      text: String(totalSites),
      meta:
        inactiveCount > 0
          ? `${activeSites.length} active · ${inactiveCount} inactive preserved in history`
          : "All registered sites active",
    },
    {
      label: "Authorized Targets",
      tag: "FR-02 / FR-03",
      raw: authorizedCount,
      text: `${authorizedCount} / ${activeSites.length}`,
      format: (value) => `${Math.round(value)} / ${activeSites.length}`,
      meta:
        unverifiedCount > 0
          ? `${unverifiedCount} awaiting ownership verification`
          : "All active sites eligible for scanning",
    },
    {
      label: "Open Findings",
      tag: "Active Sites",
      raw: fleetOpenFindings,
      text: String(fleetOpenFindings),
      meta:
        fleetCriticalOpen > 0
          ? `${fleetCriticalOpen} critical severity finding${fleetCriticalOpen === 1 ? "" : "s"} active`
          : "Zero critical findings across active sites",
    },
    {
      label: "Regression Alerts",
      tag: "Monitoring",
      raw: regressions.length,
      text: String(regressions.length),
      meta: `${reappearedEvents} reappeared · ${newFindingEvents} new alerts`,
    },
  ];

  for (const card of kpis) {
    const valueNode = el("div", {
      className: state.loadingOverview ? "metric-value placeholder-value" : "metric-value",
      text: state.loadingOverview ? "—" : animateKpis ? "0" : card.text,
    });
    kpiRoot.appendChild(
      el("article", { className: "metric-card" }, [
        el("div", { className: "metric-header" }, [
          el("span", { className: "metric-label", text: card.label }),
          el("span", { className: "slot-tag", text: card.tag }),
        ]),
        valueNode,
        el("p", { className: "metric-meta", text: card.meta }),
      ])
    );
    if (animateKpis) {
      animateNumber(valueNode, card.raw, {
        duration: 700,
        format: card.format || ((value) => String(Math.round(value))),
      });
    }
  }

  if (animateKpis) {
    applyEntranceClass(kpiRoot, "is-entering", 800);
  }

  const selectedSite =
    (state.sites || []).find((s) => s.id === state.selectedSiteId) || null;
  const selectedSiteScans = selectedSite
    ? state.scansBySite.get(selectedSite.id) || []
    : [];
  const latestSelectedScan =
    selectedSiteScans.length > 0 ? selectedSiteScans[0] : null;
  const scoredScanList = selectedSiteScans.filter(
    (scan) => scan.is_complete_coverage && scan.posture_score !== null
  );

  // 2. Large Circular Posture Score
  if (state.loadingOverview && state.sites.length === 0) {
    clear(gaugeRoot);
    gaugeRoot.appendChild(createLoadingState("Loading posture score..."));
  } else {
    renderPostureGauge(
      gaugeRoot,
      scoredScanList[0] || latestSelectedScan,
      selectedSite,
      scoredScanList[1] || null,
      { newestScan: latestSelectedScan }
    );
  }

  // 3. Finding Severity Distribution
  const severityScope =
    selectedSite && state.overviewSeverityScope === "site" ? "site" : "fleet";
  const severityScopeLabel =
    severityScope === "site" ? "Selected Site" : "All Active Sites";
  if (severityToggleBtn) {
    severityToggleBtn.textContent = `Scope: ${severityScopeLabel}`;
    severityToggleBtn.setAttribute(
      "aria-label",
      `Severity scope is ${severityScopeLabel}. Activate to switch scope.`
    );
    severityToggleBtn.disabled = !selectedSite;
  }

  if (state.loadingOverview && state.sites.length === 0) {
    clear(severityRoot);
    severityRoot.appendChild(createSkeleton(5));
  } else {
    const counts = {};
    for (const sev of SEVERITY_ORDER) counts[sev] = 0;

    let scopeLabel = "Selected Site";
    if (severityScope === "fleet") {
      scopeLabel = `All Active Sites (${activeSites.length})`;
      for (const site of activeSites) {
        for (const f of state.findingsBySite.get(site.id) || []) {
          if (f.lifecycle_state !== "resolved" && counts[f.latest_severity] !== undefined) {
            counts[f.latest_severity] += 1;
          }
        }
      }
    } else {
      scopeLabel = selectedSite.name;
      for (const f of state.findingsBySite.get(selectedSite.id) || []) {
        if (f.lifecycle_state !== "resolved" && counts[f.latest_severity] !== undefined) {
          counts[f.latest_severity] += 1;
        }
      }
    }
    renderSeverityDistribution(severityRoot, counts, scopeLabel);
  }

  // 4. Recent Scan Activity
  clear(activityRoot);
  if (state.loadingOverview && state.sites.length === 0) {
    activityRoot.appendChild(createSkeleton(4));
  } else {
    const siteLookup = makeSiteLookup(state.sites);
    const activityList = selectedSite && selectedSiteScans.length > 0
      ? selectedSiteScans.slice(0, 3)
      : collectRecentFleetScans(state.scansBySite).slice(0, 3);

    if (activityList.length === 0) {
      activityRoot.appendChild(
        createEmptyState(
          "No Scan Executions Recorded",
          "Run a Basic Scan from Websites or Scans to populate real scan coverage and posture scores."
        )
      );
    } else {
      const feed = el("ul", { className: "activity-feed" });
      const activitySignature = activityList.map((scan) => scan.id).join(",");
      if (state.activitySignature !== activitySignature) {
        state.activitySignature = activitySignature;
        applyEntranceClass(feed, "is-entering", 900);
      }
      for (const scan of activityList) {
        const ownerSite = siteLookup.get(scan.site_id);
        const siteLabel = ownerSite ? ownerSite.name : scan.site_name_snapshot;
        const reqLen = (scan.requested_checks || []).length;
        const hasIssues = scan.failed_checks_count > 0 || scan.skipped_checks_count > 0;

        feed.appendChild(
          el("li", { className: "activity-item" }, [
            el("div", { className: "activity-item-top" }, [
              el("span", { className: "activity-title", text: `${siteLabel} · Scan #${scan.id}` }),
              statusBadge(scan.status, scanStatusVariant(scan.status)),
            ]),
            el("div", { className: "activity-item-meta" }, [
              buildPostureCell(scan),
              el("span", {
                className: hasIssues ? "coverage-warn-text mono-num" : "muted-text mono-num",
                text: `${scan.completed_checks_count}/${reqLen} checks`,
              }),
              el("span", {
                className: "muted-text",
                text: scan.trigger_source,
              }),
            ]),
            el("div", { className: "activity-item-actions" }, [
              el("span", {
                className: "muted-text mono-num",
                text: formatUtc(scan.finished_at || scan.queued_at),
              }),
              el("div", { className: "inline-actions" }, [
                (() => {
                  const btn = el("button", {
                    className: "btn-ghost btn-xs",
                    text: "Inspect",
                    attrs: { type: "button" },
                  });
                  btn.addEventListener("click", () => actions.inspectScan(scan.site_id, scan.id));
                  return btn;
                })(),
                buildReportLink(scan, actions.reportUrl),
              ]),
            ]),
          ])
        );
      }
      activityRoot.appendChild(feed);
    }
  }

  // 5. Historical Posture Time-Series Chart
  if (state.loadingOverview && state.sites.length === 0) {
    clear(trendRoot);
    trendRoot.appendChild(createSkeleton(4));
  } else {
    buildTrendRangeControls(
      document.getElementById("overview-trend-controls"),
      state,
      actions
    );
    renderPostureTrendChart(
      trendRoot,
      filterScansByRange(selectedSiteScans, state.trendRange || "30d"),
      selectedSite
    );
    replayChartAnimations(trendRoot);
  }

  // 6. Regression Alerts & Remediation Visibility
  clear(alertsRoot);
  if (state.loadingOverview && state.sites.length === 0) {
    alertsRoot.appendChild(createLoadingState("Loading regressions & open findings..."));
  } else {
    const siteLookup = makeSiteLookup(state.sites);
    const openSiteFindings = selectedSite
      ? (state.findingsBySite.get(selectedSite.id) || [])
          .filter((f) => f.lifecycle_state !== "resolved")
          .sort((a, b) => SEVERITY_ORDER.indexOf(a.latest_severity) - SEVERITY_ORDER.indexOf(b.latest_severity))
          .slice(0, 2)
      : [];

    const recentRegs = regressions.slice(0, 2);
    if (recentRegs.length === 0 && openSiteFindings.length === 0) {
      alertsRoot.appendChild(
        createEmptyState(
          "No Active Regressions or Open Findings",
          "Regression events and remediation priorities appear here once detected across scans."
        )
      );
    } else {
      const container = el("div", { className: "stacked-sections" });

      if (recentRegs.length > 0) {
        container.appendChild(el("div", { className: "mini-section-heading", text: "Latest Regression Alerts" }));
        const regList = el("ul", { className: "compact-list" });
        for (const reg of recentRegs) {
          const target = siteLookup.get(reg.site_id);
          regList.appendChild(
            el("li", { className: "compact-item" }, [
              el("div", { className: "compact-item-head" }, [
                statusBadge(SEVERITY_LABELS[reg.severity] || reg.severity, reg.severity === "critical" || reg.severity === "high" ? "critical" : "warn"),
                el("span", { className: "compact-title", text: reg.title }),
              ]),
              el("div", { className: "compact-sub" }, [
                el("span", { text: `${target ? target.name : `Site #${reg.site_id}`} · ${reg.event_type}` }),
                reg.dedup_suppressed ? statusBadge("Dedup suppressed", "neutral") : null,
              ]),
            ])
          );
        }
        container.appendChild(regList);
      }

      if (openSiteFindings.length > 0 && selectedSite) {
        container.appendChild(
          el("div", { className: "mini-section-heading", text: `Remediation Priorities · ${selectedSite.name}` })
        );
        const remList = el("ul", { className: "compact-list" });
        for (const f of openSiteFindings) {
          const btn = el("button", {
            className: "btn-ghost btn-xs",
            text: "Remediation",
            attrs: { type: "button" },
          });
          btn.addEventListener("click", () => actions.inspectFinding(selectedSite.id, f.id));
          remList.appendChild(
            el("li", { className: "compact-item" }, [
              el("div", { className: "compact-item-head" }, [
                statusBadge(SEVERITY_LABELS[f.latest_severity] || f.latest_severity, f.latest_severity === "critical" || f.latest_severity === "high" ? "critical" : "warn"),
                el("span", { className: "compact-title", text: f.latest_title }),
              ]),
              el("div", { className: "compact-sub" }, [
                el("span", { className: "muted-text", text: `${checkTitle(f.check_id)} · ${f.lifecycle_state}` }),
                btn,
              ]),
            ])
          );
        }
        container.appendChild(remList);
      }

      alertsRoot.appendChild(container);
    }
  }

  // 7. Website Inventory & Ownership Status Table
  clear(inventoryRoot);
  if (state.loadingOverview && state.sites.length === 0) {
    inventoryRoot.appendChild(createSkeleton(5));
  } else if (!state.sites || state.sites.length === 0) {
    inventoryRoot.appendChild(
      createEmptyState(
        "No Registered Websites",
        "Register a verified external target or authorized local-lab target in the Websites section to begin monitoring."
      )
    );
  } else {
    inventoryRoot.appendChild(buildOverviewInventoryTable(state, actions));
  }
}

function collectRecentFleetScans(scansBySite) {
  const all = [];
  for (const list of scansBySite.values()) {
    for (const scan of list) {
      all.push(scan);
    }
  }
  all.sort((a, b) => {
    const ta = new Date(a.finished_at || a.queued_at || 0).getTime();
    const tb = new Date(b.finished_at || b.queued_at || 0).getTime();
    if (tb !== ta) return tb - ta;
    return b.id - a.id;
  });
  return all;
}

function buildOverviewInventoryTable(state, actions) {
  const tbody = el("tbody");
  for (const site of state.sites) {
    const scans = state.scansBySite.get(site.id) || [];
    const latestScan = scans.length > 0 ? scans[0] : null;
    const findings = state.findingsBySite.get(site.id) || [];
    const openCount = findings.filter((f) => f.lifecycle_state !== "resolved").length;
    const isSelected = site.id === state.selectedSiteId;

    const selectBtn = el("button", {
      className: isSelected ? "btn-secondary btn-xs" : "btn-ghost btn-xs",
      text: isSelected ? "Selected" : "Select",
      attrs: { type: "button" },
    });
    selectBtn.addEventListener("click", () => actions.selectSite(site.id));

    const scanBusyKey = `scan:${site.id}`;
    const scanBaseDisabled = !site.is_active || site.verification_status !== "verified";
    const scanBtn = el("button", {
      className: "btn-primary btn-xs",
      text: state.busyActions.has(scanBusyKey) ? "Scanning..." : "Scan",
      attrs: busyButtonAttrs(state, scanBusyKey, {
        idleLabel: "Scan",
        busyLabel: "Scanning...",
        baseDisabled: scanBaseDisabled,
      }),
    });
    scanBtn.addEventListener("click", () => actions.runQuickScan(site.id));

    const verifyBtn =
      !site.is_local_lab && site.verification_status !== "verified" && site.is_active
        ? (() => {
            const b = el("button", {
              className: "btn-ghost btn-xs",
              text: "Verify",
              attrs: { type: "button" },
            });
            b.addEventListener("click", () => {
              actions.selectSite(site.id);
              actions.navigate("websites");
            });
            return b;
          })()
        : null;

    const row = el(
      "tr",
      { className: isSelected ? "is-selected-row" : "" },
      [
        el("td", {}, [
          el("div", { className: "cell-title", text: site.name }),
          !site.is_active ? statusBadge("Inactive", "neutral") : null,
        ]),
        el("td", { className: "mono-text" }, [
          el("div", { text: `${site.normalized_origin}${site.target_path === "/" ? "" : site.target_path}` }),
          site.is_local_lab ? statusBadge("Local Lab", "info") : null,
        ]),
        el("td", {}, [
          statusBadge(
            `${site.verification_status} (${site.verification_method})`,
            verificationVariant(site)
          ),
        ]),
        el("td", {}, [buildPostureCell(latestScan)]),
        el("td", {}, [buildCoverageCell(latestScan)]),
        el("td", { className: "mono-num", text: String(openCount) }),
        el("td", {
          className: "mono-num",
          text: latestScan ? formatUtc(latestScan.finished_at || latestScan.queued_at) : "—",
        }),
        el("td", {}, [
          el("div", { className: "inline-actions" }, [selectBtn, scanBtn, verifyBtn]),
        ]),
      ]
    );
    tbody.appendChild(row);
  }

  return el("div", { className: "table-wrap" }, [
    el("table", { className: "data-table" }, [
      el("thead", {}, [
        el("tr", {}, [
          el("th", { text: "Site", attrs: { scope: "col" } }),
          el("th", { text: "Target Origin", attrs: { scope: "col" } }),
          el("th", { text: "Ownership", attrs: { scope: "col" } }),
          el("th", { text: "Latest Posture", attrs: { scope: "col" } }),
          el("th", { text: "Coverage", attrs: { scope: "col" } }),
          el("th", { text: "Open Findings", attrs: { scope: "col" } }),
          el("th", { text: "Last Scan (UTC)", attrs: { scope: "col" } }),
          el("th", { text: "Actions", attrs: { scope: "col" } }),
        ]),
      ]),
      tbody,
    ]),
  ]);
}

const TREND_RANGES = [
  { id: "30d", label: "30D", aria: "Show scans from the last 30 days" },
  { id: "90d", label: "90D", aria: "Show scans from the last 90 days" },
  { id: "all", label: "All time", aria: "Show all recorded scans" },
];

function buildTrendRangeControls(host, state, actions) {
  if (!host) return;
  clear(host);
  const current = state.trendRange || "30d";
  for (const range of TREND_RANGES) {
    const btn = el("button", {
      className: current === range.id ? "range-btn is-active" : "range-btn",
      text: range.label,
      attrs: {
        type: "button",
        "aria-pressed": current === range.id ? "true" : "false",
        "aria-label": range.aria,
      },
    });
    btn.addEventListener("click", () => actions.setTrendRange(range.id));
    host.appendChild(btn);
  }
}

function buildAnalyticsPanel(title, caption, span, actionNode) {
  const body = el("div", { className: "panel-body" });
  const panel = el("article", { className: `panel ${span}` }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: title }),
        el("p", { className: "panel-caption", text: caption }),
      ]),
      actionNode || null,
    ]),
    body,
  ]);
  return { panel, body };
}

export function renderAnalyticsView(state, actions) {
  const root = document.getElementById("view-analytics-root");
  if (!root) return;
  clear(root);

  const allSites = state.sites || [];
  const activeSites = allSites.filter((site) => site.is_active);

  if (state.loadingOverview && allSites.length === 0) {
    root.appendChild(createLoadingState("Loading analytics telemetry..."));
    return;
  }

  if (activeSites.length === 0) {
    root.appendChild(
      createEmptyState(
        "No Active Websites",
        "Register and verify a website, then run a Basic Scan to build posture analytics."
      )
    );
    return;
  }

  const now = Date.now();
  const fleetScans = [];
  const scansBySite = new Map();
  for (const site of activeSites) {
    const list = state.scansBySite.get(site.id) || [];
    scansBySite.set(site.id, list);
    for (const scan of list) fleetScans.push(scan);
  }

  const scans30 = filterScansByRange(fleetScans, "30d", now);
  const terminal30 = scans30.filter((scan) => isTerminalScanStatus(scan.status));
  const completed30 = terminal30.filter((scan) => scan.status === "completed").length;
  const successRate =
    terminal30.length > 0 ? Math.round((completed30 / terminal30.length) * 100) : null;

  const fleetCounts = {};
  for (const sev of SEVERITY_ORDER) fleetCounts[sev] = 0;
  let fleetOpen = 0;
  let fleetCritical = 0;
  for (const site of activeSites) {
    for (const finding of state.findingsBySite.get(site.id) || []) {
      if (finding.lifecycle_state === "resolved") continue;
      if (fleetCounts[finding.latest_severity] !== undefined) {
        fleetCounts[finding.latest_severity] += 1;
      }
      fleetOpen += 1;
      if (finding.latest_severity === "critical") fleetCritical += 1;
    }
  }

  const siteSummaries = activeSites.map((site) => {
    const scans = scansBySite.get(site.id) || [];
    const scored = scans.filter(
      (scan) => scan.is_complete_coverage && scan.posture_score !== null
    );
    const openCount = (state.findingsBySite.get(site.id) || []).filter(
      (finding) => finding.lifecycle_state !== "resolved"
    ).length;
    return {
      site,
      scans,
      latest: scored[0] || null,
      previous: scored[1] || null,
      openCount,
    };
  });
  const scoredSites = siteSummaries.filter((item) => item.latest);
  const averageScore =
    scoredSites.length > 0
      ? Math.round(
          scoredSites.reduce((sum, item) => sum + item.latest.posture_score, 0) /
            scoredSites.length
        )
      : null;

  const kpis = [
    {
      label: "Average Posture Score",
      tag: "Fleet",
      value: averageScore === null ? "—" : `${averageScore}/100`,
      meta:
        scoredSites.length === 0
          ? "No complete-coverage scans scored yet"
          : scoredSites.length === activeSites.length
            ? `Across all ${activeSites.length} active website${
                activeSites.length === 1 ? "" : "s"
              }`
            : `Across ${scoredSites.length} of ${activeSites.length} active websites`,
    },
    {
      label: "Scans · 30 Days",
      tag: "Activity",
      value: String(scans30.length),
      meta:
        fleetScans.length === 0
          ? "No scan executions recorded yet"
          : fleetScans.length === scans30.length
            ? "All recorded scans fall inside this window"
            : `${fleetScans.length} scans in total history`,
    },
    {
      label: "Scan Success Rate",
      tag: "30 Days",
      value: successRate === null ? "—" : `${successRate}%`,
      meta:
        terminal30.length === 0
          ? "No terminal scans in this window"
          : `${completed30} completed of ${terminal30.length} terminal scans`,
    },
    {
      label: "Open Findings",
      tag: "Fleet",
      value: String(fleetOpen),
      meta:
        fleetCritical > 0
          ? `${fleetCritical} critical severity still active`
          : "Zero critical findings across active sites",
    },
  ];

  const kpiStrip = el("div", {
    className: "kpi-strip analytics-kpis",
    attrs: { "aria-label": "Analytics summary metrics" },
  });
  for (const card of kpis) {
    kpiStrip.appendChild(
      el("article", { className: "metric-card" }, [
        el("div", { className: "metric-header" }, [
          el("span", { className: "metric-label", text: card.label }),
          el("span", { className: "slot-tag", text: card.tag }),
        ]),
        el("div", { className: "metric-value", text: card.value }),
        el("p", { className: "metric-meta", text: card.meta }),
      ])
    );
  }
  root.appendChild(kpiStrip);

  const grid = el("div", { className: "dashboard-grid analytics-grid" });

  const focusSite =
    activeSites.find((site) => site.id === state.selectedSiteId) || activeSites[0];
  const trendControls = el("div", { className: "chart-toolbar" });
  buildTrendRangeControls(trendControls, state, actions);
  const trendPanel = buildAnalyticsPanel(
    `Posture Trend · ${focusSite.name}`,
    "Smooth score progression with hover inspection (UTC)",
    "panel-span-8",
    trendControls
  );
  grid.appendChild(trendPanel.panel);
  renderPostureTrendChart(
    trendPanel.body,
    filterScansByRange(scansBySite.get(focusSite.id) || [], state.trendRange || "30d"),
    focusSite
  );

  const severityPanel = buildAnalyticsPanel(
    "Severity Mix",
    "Open findings by severity tier across active sites",
    "panel-span-4",
    el("span", { className: "slot-tag", text: "Fleet" })
  );
  grid.appendChild(severityPanel.panel);
  renderSeverityDistribution(
    severityPanel.body,
    fleetCounts,
    `All Active Sites (${activeSites.length})`
  );

  const activityPanel = buildAnalyticsPanel(
    "Scan Activity · Last 14 Days",
    "Scan outcomes per UTC day across active websites",
    "panel-span-8",
    el("span", { className: "slot-tag", text: "Timeline" })
  );
  grid.appendChild(activityPanel.panel);
  renderScanActivityChart(activityPanel.body, fleetScans, {
    days: 14,
    scopeLabel: `All Active Sites (${activeSites.length})`,
  });

  const comparePanel = buildAnalyticsPanel(
    "Website Comparison",
    "Latest score, change and open findings per site",
    "panel-span-4",
    el("span", { className: "slot-tag", text: "Inventory" })
  );
  grid.appendChild(comparePanel.panel);

  const ranked = [...siteSummaries].sort((a, b) => {
    if (a.latest && !b.latest) return -1;
    if (!a.latest && b.latest) return 1;
    if (a.latest && b.latest) return a.latest.posture_score - b.latest.posture_score;
    return a.site.name.localeCompare(b.site.name);
  });

  const compareList = el("ul", {
    className: "compare-list",
    attrs: { "aria-label": "Website posture comparison" },
  });
  for (const item of ranked) {
    let deltaNode;
    if (item.latest && item.previous) {
      const delta = item.latest.posture_score - item.previous.posture_score;
      deltaNode = el("span", {
        className:
          delta > 0
            ? "compare-delta is-up"
            : delta < 0
              ? "compare-delta is-down"
              : "compare-delta is-flat",
        text:
          delta === 0
            ? "No change"
            : `${delta > 0 ? "+" : ""}${delta} pts`,
      });
    } else {
      deltaNode = el("span", {
        className: "compare-delta is-flat",
        text: item.latest ? "Baseline scan" : "Not scored",
      });
    }

    const row = el(
      "button",
      {
        className: "compare-item",
        attrs: {
          type: "button",
          "aria-label": `Open ${item.site.name} in the website view`,
        },
      },
      [
        el("span", { className: "compare-head" }, [
          el("span", { className: "compare-name", text: item.site.name }),
          buildPostureCell(item.latest),
        ]),
        el("span", { className: "compare-meta" }, [
          createSparkline(item.scans),
          deltaNode,
          el("span", {
            className: "muted-text mono-num",
            text: `${item.openCount} open`,
          }),
        ]),
        el("span", {
          className: "compare-sub",
          text: item.latest
            ? `Last score ${formatUtc(
                item.latest.finished_at || item.latest.queued_at
              )} · ${item.scans.length} scan${item.scans.length === 1 ? "" : "s"}`
            : "No persisted scan executions yet",
        }),
      ]
    );
    row.addEventListener("click", () => actions.selectSite(item.site.id));
    compareList.appendChild(el("li", { className: "compare-list-item" }, [row]));
  }
  comparePanel.body.appendChild(compareList);

  if (fleetScans.length === 0) {
    comparePanel.body.appendChild(
      el("p", {
        className: "placeholder-note",
        text: "No scans yet. Scores and sparklines appear after the first completed scan.",
      })
    );
  }

  root.appendChild(grid);
}

export function renderWebsitesView(state, actions) {
  const root = document.getElementById("view-websites-root");
  if (!root) return;
  clear(root);

  const selectedSite =
    (state.sites || []).find((s) => s.id === state.selectedSiteId) || null;

  // Registration Form Panel (preserve user draft in memory across busy/error states)
  const regDraft = state.draftRegisterSite || { name: "", targetUrl: "", requestLocalLab: false };
  const nameInput = el("input", {
    className: "field-input",
    attrs: {
      id: "reg-site-name",
      type: "text",
      placeholder: "e.g., Production Marketing",
      maxlength: "120",
      required: "required",
    },
  });
  nameInput.value = regDraft.name || "";
  nameInput.addEventListener("input", () => {
    regDraft.name = nameInput.value;
    state.draftRegisterSite = regDraft;
  });

  const urlInput = el("input", {
    className: "field-input",
    attrs: {
      id: "reg-site-url",
      type: "text",
      placeholder: "https://example.com/",
      maxlength: "2048",
      required: "required",
    },
  });
  urlInput.value = regDraft.targetUrl || "";
  urlInput.addEventListener("input", () => {
    regDraft.targetUrl = urlInput.value;
    state.draftRegisterSite = regDraft;
  });

  const labCheckbox = el("input", {
    attrs: {
      id: "reg-site-lab",
      type: "checkbox",
      ...(regDraft.requestLocalLab ? { checked: "checked" } : {}),
    },
  });
  labCheckbox.checked = Boolean(regDraft.requestLocalLab);
  labCheckbox.addEventListener("change", () => {
    regDraft.requestLocalLab = labCheckbox.checked;
    state.draftRegisterSite = regDraft;
  });

  const submitBtn = el("button", {
    className: "btn-primary",
    text: state.busyActions.has("register-site") ? "Registering..." : "Register Website",
    attrs: busyButtonAttrs(state, "register-site", {
      type: "submit",
      idleLabel: "Register Website",
      busyLabel: "Registering...",
    }),
  });

  const regForm = el("form", { className: "inline-form-grid" }, [
    el("div", { className: "field-group" }, [
      el("label", { className: "field-label", text: "Display Name", attrs: { for: "reg-site-name" } }),
      nameInput,
    ]),
    el("div", { className: "field-group field-wide" }, [
      el("label", { className: "field-label", text: "Target URL", attrs: { for: "reg-site-url" } }),
      urlInput,
    ]),
    el("label", { className: "checkbox-label" }, [
      labCheckbox,
      el("span", { text: "Authorized local lab target" }),
    ]),
    submitBtn,
  ]);

  regForm.addEventListener("submit", (event) => {
    event.preventDefault();
    actions.registerSite({
      name: nameInput.value.trim(),
      target_url: urlInput.value.trim(),
      request_local_lab: labCheckbox.checked,
    });
  });

  const regPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: "Register Target Website" }),
        el("p", {
          className: "panel-caption",
          text: "External sites require DNS TXT or HTTPS file-token verification before scanning. Local-lab targets require server allowlist authorization.",
        }),
      ]),
      el("span", { className: "slot-tag", text: "POST /api/sites" }),
    ]),
    el("div", { className: "panel-body" }, [regForm]),
  ]);

  // Inventory Table Panel
  const inactiveToggle = el("input", {
    attrs: {
      id: "toggle-include-inactive",
      type: "checkbox",
      ...(state.includeInactive ? { checked: "checked" } : {}),
    },
  });
  inactiveToggle.addEventListener("change", () =>
    actions.setIncludeInactive(inactiveToggle.checked)
  );

  let inventoryContent;
  if (state.sites.length === 0) {
    inventoryContent = createEmptyState(
      "No Registered Sites",
      "Add an authorized website above to start verification and posture scanning."
    );
  } else {
    const tbody = el("tbody");
    for (const site of state.sites) {
      const isSelected = site.id === state.selectedSiteId;
      const selectBtn = el("button", {
        className: isSelected ? "btn-secondary btn-xs" : "btn-ghost btn-xs",
        text: isSelected ? "Selected" : "Manage",
        attrs: { type: "button" },
      });
      selectBtn.addEventListener("click", () => actions.selectSite(site.id));

      const confirmingDeactivate = state.pendingDeactivateSiteId === site.id;
      const lifecycleBtn = site.is_active
        ? el("button", {
            className: "btn-danger-ghost btn-xs",
            text: state.busyActions.has(`delete:${site.id}`)
              ? "Deactivating..."
              : confirmingDeactivate
                ? "Confirm Deactivate"
                : "Deactivate",
            attrs: busyButtonAttrs(state, `delete:${site.id}`, {
              idleLabel: confirmingDeactivate ? "Confirm Deactivate" : "Deactivate",
              busyLabel: "Deactivating...",
            }),
          })
        : el("button", {
            className: "btn-ghost btn-xs",
            text: state.busyActions.has(`reactivate:${site.id}`) ? "Reactivating..." : "Reactivate",
            attrs: busyButtonAttrs(state, `reactivate:${site.id}`, {
              idleLabel: "Reactivate",
              busyLabel: "Reactivating...",
            }),
          });

      lifecycleBtn.addEventListener("click", () =>
        site.is_active
          ? actions.deactivateSite(site.id)
          : actions.reactivateSite(site.id)
      );

      tbody.appendChild(
        el("tr", { className: isSelected ? "is-selected-row" : "" }, [
          el("td", {}, [
            el("div", { className: "cell-title", text: site.name }),
            el("div", { className: "muted-text mono-num", text: `ID #${site.id}` }),
          ]),
          el("td", { className: "mono-text" }, [
            el("div", { text: `${site.normalized_origin}${site.target_path === "/" ? "" : site.target_path}` }),
            el("div", {
              className: "muted-text",
              text: `${site.scheme.toUpperCase()} · ${site.hostname}:${site.port}`,
            }),
          ]),
          el("td", {}, [
            statusBadge(site.verification_status, verificationVariant(site)),
            el("div", { className: "muted-text", text: `Method: ${site.verification_method}` }),
          ]),
          el("td", {}, [
            statusBadge(site.is_active ? "Active" : "Inactive", site.is_active ? "ok" : "neutral"),
          ]),
          el("td", { className: "mono-num", text: formatUtc(site.verified_at || site.updated_at) }),
          el("td", {}, [
            el("div", { className: "inline-actions" }, [selectBtn, lifecycleBtn]),
          ]),
        ])
      );
    }

    inventoryContent = el("div", { className: "table-wrap" }, [
      el("table", { className: "data-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Site", attrs: { scope: "col" } }),
            el("th", { text: "Normalized Target", attrs: { scope: "col" } }),
            el("th", { text: "Verification", attrs: { scope: "col" } }),
            el("th", { text: "State", attrs: { scope: "col" } }),
            el("th", { text: "Verified / Updated (UTC)", attrs: { scope: "col" } }),
            el("th", { text: "Actions", attrs: { scope: "col" } }),
          ]),
        ]),
        tbody,
      ]),
    ]);
  }

  const listPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: "Managed Website Registry" }),
        el("p", {
          className: "panel-caption",
          text: "Soft-deletion preserves historical scans, findings, and printable reports.",
        }),
      ]),
      el("label", { className: "checkbox-label" }, [
        inactiveToggle,
        el("span", { text: "Show inactive" }),
      ]),
    ]),
    inventoryContent,
  ]);

  // Ownership Verification Panel for Selected Site
  const verifyPanel = buildVerificationPanel(selectedSite, state, actions);

  root.appendChild(el("div", { className: "stacked-views" }, [regPanel, listPanel, verifyPanel]));
}

function buildVerificationPanel(site, state, actions) {
  const panelBody = el("div", { className: "panel-body" });

  if (!site) {
    panelBody.appendChild(
      createEmptyState(
        "Select a Website",
        "Choose a registered site above to inspect or run FR-02 ownership verification challenges."
      )
    );
  } else if (site.is_local_lab) {
    panelBody.appendChild(
      createEmptyState(
        `${site.name} uses Local-Lab Authorization (FR-03)`,
        "Explicitly configured local-lab origins do not require external DNS TXT or HTTPS file-token challenges."
      )
    );
  } else {
    const methodSelect = el("select", {
      className: "field-select",
      attrs: { id: "challenge-method-select" },
    }, [
      el("option", { text: "DNS TXT Record (dns_txt)", attrs: { value: "dns_txt" } }),
      el("option", { text: "HTTPS Well-Known File (file_token)", attrs: { value: "file_token" } }),
    ]);
    methodSelect.value = state.draftChallengeMethod === "file_token" ? "file_token" : "dns_txt";
    methodSelect.addEventListener("change", () => {
      state.draftChallengeMethod = methodSelect.value;
    });

    const issueBusyKey = `issue-challenge:${site.id}`;
    const issueBtn = el("button", {
      className: "btn-primary",
      text: state.busyActions.has(issueBusyKey)
        ? "Issuing..."
        : "Issue Verification Challenge",
      attrs: busyButtonAttrs(state, issueBusyKey, {
        idleLabel: "Issue Verification Challenge",
        busyLabel: "Issuing...",
        baseDisabled: !site.is_active,
      }),
    });
    issueBtn.addEventListener("click", () =>
      actions.issueChallenge(site.id, methodSelect.value)
    );

    const toolbar = el("div", { className: "toolbar-row" }, [
      el("div", { className: "inline-actions" }, [
        el("label", { className: "field-label", text: "Proof Method", attrs: { for: "challenge-method-select" } }),
        methodSelect,
        issueBtn,
      ]),
      statusBadge(`Status: ${site.verification_status}`, verificationVariant(site)),
    ]);
    panelBody.appendChild(toolbar);

    // Ephemeral in-memory one-time raw_token display (never stored in browser storage).
    const issuance = state.ephemeralChallengeIssuance;
    if (issuance && issuance.challenge && issuance.challenge.site_id === site.id) {
      const copyBtn = el("button", {
        className: "btn-secondary btn-xs",
        text: "Copy Token",
        attrs: { type: "button" },
      });
      copyBtn.addEventListener("click", () =>
        copyTextSafe(issuance.raw_token, copyBtn, "Copy Token")
      );
      const dismissBtn = el("button", {
        className: "btn-ghost btn-xs",
        text: "Dismiss",
        attrs: { type: "button" },
      });
      dismissBtn.addEventListener("click", () => actions.dismissChallengeToken());

      const instr = issuance.instructions || {};
      panelBody.appendChild(
        el("div", { className: "ephemeral-token-box" }, [
          el("div", { className: "ephemeral-token-header" }, [
            el("strong", { text: `One-Time Verification Token (Challenge #${issuance.challenge.id})` }),
            el("div", { className: "inline-actions" }, [copyBtn, dismissBtn]),
          ]),
          el("p", {
            className: "muted-text",
            text: "Displayed in memory once and never saved to browser storage. Place this exact value before verifying:",
          }),
          el("pre", { className: "code-block", text: issuance.raw_token }),
          el("p", { className: "muted-text", text: instr.summary || "" }),
          el("p", {
            className: "muted-text mono-text",
            text: instr.dns_record_name
              ? `DNS TXT Target: ${instr.dns_record_name}`
              : instr.http_url
                ? `HTTPS File URL: ${instr.http_url}`
                : "",
          }),
        ])
      );
    }

    const challenges = state.challengesBySite.get(site.id) || [];
    if (challenges.length === 0) {
      panelBody.appendChild(
        createEmptyState(
          "No Challenges Issued Yet",
          "Issue a DNS TXT or HTTPS file-token challenge above to verify ownership of this domain."
        )
      );
    } else {
      const tbody = el("tbody");
      for (const ch of challenges) {
        const canVerify = ch.status === "pending" && site.is_active;
        const verifyBtn = el("button", {
          className: "btn-secondary btn-xs",
          text: state.busyActions.has(`verify:${ch.id}`) ? "Verifying..." : "Verify Proof",
          attrs: busyButtonAttrs(state, `verify:${ch.id}`, {
            idleLabel: "Verify Proof",
            busyLabel: "Verifying...",
            baseDisabled: !canVerify,
          }),
        });
        verifyBtn.addEventListener("click", () => actions.verifyChallenge(site.id, ch.id));

        tbody.appendChild(
          el("tr", {}, [
            el("td", { className: "mono-num", text: `#${ch.id}` }),
            el("td", { text: ch.method }),
            el("td", {}, [
              statusBadge(
                ch.status,
                ch.status === "verified" ? "ok" : ch.status === "pending" ? "info" : "critical"
              ),
            ]),
            el("td", { className: "mono-text", text: ch.expected_location }),
            el("td", { className: "mono-num", text: `${ch.attempt_count}/${ch.max_attempts}` }),
            el("td", {
              className: ch.last_error_code ? "coverage-warn-text" : "muted-text",
              text: ch.last_error_detail || ch.last_error_code || "—",
            }),
            el("td", { className: "mono-num", text: formatUtc(ch.expires_at) }),
            el("td", {}, [verifyBtn]),
          ])
        );
      }

      panelBody.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", { className: "data-table" }, [
            el("thead", {}, [
              el("tr", {}, [
                el("th", { text: "ID", attrs: { scope: "col" } }),
                el("th", { text: "Method", attrs: { scope: "col" } }),
                el("th", { text: "Status", attrs: { scope: "col" } }),
                el("th", { text: "Expected Location", attrs: { scope: "col" } }),
                el("th", { text: "Attempts", attrs: { scope: "col" } }),
                el("th", { text: "Last Outcome", attrs: { scope: "col" } }),
                el("th", { text: "Expires (UTC)", attrs: { scope: "col" } }),
                el("th", { text: "Action", attrs: { scope: "col" } }),
              ]),
            ]),
            tbody,
          ]),
        ])
      );
    }
  }

  return el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", {
          className: "panel-title",
          text: site ? `Ownership Verification · ${site.name}` : "Ownership Verification",
        }),
        el("p", {
          className: "panel-caption",
          text: "Server-enforced FR-02 ownership gate. Raw tokens are never retrievable via GET endpoints.",
        }),
      ]),
      el("span", { className: "slot-tag", text: "FR-02 Gate" }),
    ]),
    panelBody,
  ]);
}

export function renderScansView(state, actions) {
  const root = document.getElementById("view-scans-root");
  if (!root) return;
  clear(root);

  const selectedSite =
    (state.sites || []).find((s) => s.id === state.selectedSiteId) || null;
  if (!selectedSite) {
    root.appendChild(
      createEmptyState(
        "No Website Selected",
        "Select a registered website from the header selector or Overview to trigger and inspect scans."
      )
    );
    return;
  }

  // Trigger Scan Panel (preserve check selection draft & block empty selection)
  const storedChecks = state.draftScanChecksBySite.get(selectedSite.id);
  const selectedSet = new Set(Array.isArray(storedChecks) ? storedChecks : BASIC_CHECK_IDS);
  const checkBoxes = new Map();
  const checkChips = el("div", { className: "check-pill-grid" });

  const validationNote = el("p", {
    className: "inline-validation-note",
    text: "Select at least one check module before starting a scan.",
    attrs: { id: "scan-checks-validation", role: "alert" },
  });

  const syncCheckDraftAndNotice = () => {
    const picked = [];
    for (const [cid, box] of checkBoxes.entries()) {
      if (box.checked) picked.push(cid);
    }
    state.draftScanChecksBySite.set(selectedSite.id, picked);
    validationNote.hidden = picked.length > 0;
  };

  for (const cid of BASIC_CHECK_IDS) {
    const isChecked = selectedSet.has(cid);
    const cb = el("input", {
      attrs: {
        type: "checkbox",
        value: cid,
        ...(isChecked ? { checked: "checked" } : {}),
      },
    });
    cb.checked = isChecked;
    cb.addEventListener("change", syncCheckDraftAndNotice);
    checkBoxes.set(cid, cb);
    checkChips.appendChild(
      el("label", { className: "check-pill" }, [cb, el("span", { text: CHECK_LABELS[cid] })])
    );
  }
  validationNote.hidden = selectedSet.size > 0;

  const storedSupersede = Boolean(state.draftScanSupersedeBySite.get(selectedSite.id));
  const supersedeCb = el("input", {
    attrs: {
      type: "checkbox",
      id: "scan-supersede-cb",
      ...(storedSupersede ? { checked: "checked" } : {}),
    },
  });
  supersedeCb.checked = storedSupersede;
  supersedeCb.addEventListener("change", () => {
    state.draftScanSupersedeBySite.set(selectedSite.id, supersedeCb.checked);
  });

  const scanBusyKey = `scan:${selectedSite.id}`;
  const runScanBtn = el("button", {
    className: "btn-primary",
    text: state.busyActions.has(scanBusyKey) ? "Executing Basic Scan..." : "Run Basic Scan",
    attrs: busyButtonAttrs(state, scanBusyKey, {
      idleLabel: "Run Basic Scan",
      busyLabel: "Executing Basic Scan...",
      baseDisabled: !selectedSite.is_active || selectedSite.verification_status !== "verified",
    }),
  });

  runScanBtn.addEventListener("click", () => {
    const selectedChecks = [];
    for (const [cid, cb] of checkBoxes.entries()) {
      if (cb.checked) selectedChecks.push(cid);
    }
    if (selectedChecks.length === 0) {
      validationNote.hidden = false;
      actions.showValidationError("Select at least one check module before starting a scan.");
      return;
    }
    actions.runConfiguredScan(selectedSite.id, {
      requested_checks: selectedChecks.length === BASIC_CHECK_IDS.length ? null : selectedChecks,
      supersede_pending: supersedeCb.checked,
    });
  });

  const authNote =
    selectedSite.verification_status !== "verified"
      ? `Scanning blocked until ${selectedSite.name} completes ownership verification.`
      : !selectedSite.is_active
        ? "Site is inactive. Reactivate it in Websites to run new scans."
        : "Sequential Basic Scan runs synchronously against the verified target origin.";

  const triggerPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: `Run Basic Scan · ${selectedSite.name}` }),
        el("p", { className: "panel-caption", text: authNote }),
      ]),
      el("span", { className: "slot-tag", text: "POST /api/sites/{id}/scans" }),
    ]),
    el("div", { className: "panel-body stacked-sections" }, [
      checkChips,
      validationNote,
      el("div", { className: "toolbar-row" }, [
        el("label", { className: "checkbox-label" }, [
          supersedeCb,
          el("span", { text: "Supersede existing queued scans" }),
        ]),
        runScanBtn,
      ]),
    ]),
  ]);

  // Scan History Table Panel
  const scans = state.scansBySite.get(selectedSite.id) || [];
  let historyBody;
  if (scans.length === 0) {
    historyBody = createEmptyState(
      "No Scans Recorded",
      `No scans exist yet for ${selectedSite.name}.`
    );
  } else {
    const tbody = el("tbody");
    for (const scan of scans) {
      const isSelectedScan = scan.id === state.selectedScanId;
      const inspectBtn = el("button", {
        className: isSelectedScan ? "btn-secondary btn-xs" : "btn-ghost btn-xs",
        text: isSelectedScan ? "Inspecting" : "Check Coverage",
        attrs: { type: "button" },
      });
      inspectBtn.addEventListener("click", () => actions.selectScan(scan.id));

      tbody.appendChild(
        el("tr", { className: isSelectedScan ? "is-selected-row" : "" }, [
          el("td", { className: "mono-num", text: `#${scan.id}` }),
          el("td", {}, [statusBadge(scan.status, scanStatusVariant(scan.status))]),
          el("td", {}, [buildPostureCell(scan)]),
          el("td", {}, [buildCoverageCell(scan)]),
          el("td", { text: scan.trigger_source }),
          el("td", { className: "mono-num", text: formatUtc(scan.finished_at || scan.queued_at) }),
          el("td", {}, [
            el("div", { className: "inline-actions" }, [
              inspectBtn,
              buildReportLink(scan, actions.reportUrl),
            ]),
          ]),
        ])
      );
    }

    historyBody = el("div", { className: "table-wrap" }, [
      el("table", { className: "data-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Scan", attrs: { scope: "col" } }),
            el("th", { text: "Status", attrs: { scope: "col" } }),
            el("th", { text: "Posture", attrs: { scope: "col" } }),
            el("th", { text: "Coverage", attrs: { scope: "col" } }),
            el("th", { text: "Trigger", attrs: { scope: "col" } }),
            el("th", { text: "Timestamp (UTC)", attrs: { scope: "col" } }),
            el("th", { text: "Actions", attrs: { scope: "col" } }),
          ]),
        ]),
        tbody,
      ]),
    ]);
  }

  const historyPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: `Scan History · ${selectedSite.name}` }),
        el("p", {
          className: "panel-caption",
          text: "Ordered newest-first. Partial, failed, or interrupted scans always show Unscored.",
        }),
      ]),
      el("span", { className: "slot-tag", text: `${scans.length} scans` }),
    ]),
    historyBody,
  ]);

  // Check Coverage Detail Panel
  const detailPanel = buildScanDetailPanel(state, actions);

  root.appendChild(el("div", { className: "stacked-views" }, [triggerPanel, historyPanel, detailPanel]));
}

function buildScanDetailPanel(state, actions) {
  const scanId = state.selectedScanId;
  const body = el("div", { className: "panel-body" });

  if (!scanId) {
    body.appendChild(
      createEmptyState(
        "Select a Scan",
        "Click Check Coverage on any scan row above to inspect individual checks and failed/skipped indicators."
      )
    );
  } else if (state.loadingScanDetail) {
    body.appendChild(createLoadingState(`Loading check results for Scan #${scanId}...`));
  } else {
    const detail = state.scanChecksCache.get(scanId);
    if (!detail) {
      body.appendChild(
        createEmptyState("Check Details Unavailable", `Unable to load checks for Scan #${scanId}.`)
      );
    } else {
      const cov = detail.coverage || {};
      const failedIds = cov.failed_check_ids || [];
      const skippedIds = cov.skipped_check_ids || [];
      const incompleteIds = cov.incomplete_check_ids || [];

      const bannerClass = cov.is_complete_coverage
        ? "coverage-banner coverage-ok"
        : "coverage-banner coverage-incomplete";

      body.appendChild(
        el("div", { className: bannerClass }, [
          el("div", { className: "inline-actions" }, [
            statusBadge(
              cov.is_complete_coverage
                ? `Complete Coverage (${detail.posture_score}/100 · ${detail.posture_status})`
                : `Incomplete Coverage · ${detail.posture_status}`,
              cov.is_complete_coverage ? "ok" : "warn"
            ),
            el("span", {
              className: "mono-num",
              text: `${cov.completed_checks_count || 0}/${cov.total_requested_checks || 0} completed · ${cov.failed_checks_count || 0} failed · ${cov.skipped_checks_count || 0} skipped`,
            }),
          ]),
          !cov.is_complete_coverage
            ? el("p", {
                className: "muted-text",
                text: `Incomplete/unassessed checks: ${incompleteIds.map(checkTitle).join(", ") || "none recorded"}. Failed (${failedIds.length}) and skipped (${skippedIds.length}) checks are never treated as passing.`,
              })
            : null,
        ])
      );

      if (!detail.checks || detail.checks.length === 0) {
        body.appendChild(
          createEmptyState(
            "No Check Results Persisted",
            "This scan has not recorded check execution records."
          )
        );
      } else {
        const tbody = el("tbody");
        for (const ch of detail.checks) {
          const checkBadgeVariant =
            ch.status === "passed"
              ? "ok"
              : ch.status === "finding"
                ? "warn"
                : ch.status === "error"
                  ? "critical"
                  : "neutral";
          const controlsText = Object.entries(ch.assessed_controls || {})
            .map(([k, v]) => `${k}: ${v}`)
            .join(", ");
          tbody.appendChild(
            el("tr", {}, [
              el("td", {}, [
                el("div", { className: "cell-title", text: checkTitle(ch.check_id) }),
                el("div", { className: "muted-text mono-text", text: ch.check_id }),
              ]),
              el("td", {}, [statusBadge(ch.status, checkBadgeVariant)]),
              el("td", { text: ch.is_complete ? "Complete" : "Incomplete" }),
              el("td", { className: "mono-text", text: controlsText || "—" }),
              el("td", {
                className: ch.error_code ? "coverage-warn-text" : "muted-text",
                text: ch.error_message || ch.error_code || "—",
              }),
              el("td", { className: "mono-num", text: formatUtc(ch.executed_at) }),
            ])
          );
        }

        body.appendChild(
          el("div", { className: "table-wrap" }, [
            el("table", { className: "data-table" }, [
              el("thead", {}, [
                el("tr", {}, [
                  el("th", { text: "Check Module", attrs: { scope: "col" } }),
                  el("th", { text: "Status", attrs: { scope: "col" } }),
                  el("th", { text: "Coverage", attrs: { scope: "col" } }),
                  el("th", { text: "Assessed Controls", attrs: { scope: "col" } }),
                  el("th", { text: "Error Detail", attrs: { scope: "col" } }),
                  el("th", { text: "Executed (UTC)", attrs: { scope: "col" } }),
                ]),
              ]),
              tbody,
            ]),
          ])
        );
      }
    }
  }

  const selectedScanObj = scanId
    ? (state.scansBySite.get(state.selectedSiteId) || []).find((s) => s.id === scanId) || null
    : null;
  const cachedDetail = scanId ? state.scanChecksCache.get(scanId) : null;
  const activeScanStatus =
    (cachedDetail && cachedDetail.status) || (selectedScanObj && selectedScanObj.status) || "";
  const hasTerminalReport = Boolean(scanId && isTerminalScanStatus(activeScanStatus));

  return el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", {
          className: "panel-title",
          text: scanId ? `Check Coverage · Scan #${scanId}` : "Check Coverage Inspector",
        }),
        el("p", {
          className: "panel-caption",
          text: "Check-level outcome audit. Errors and skipped checks stay separated from passing checks.",
        }),
      ]),
      hasTerminalReport
        ? el("a", {
            className: "btn-secondary btn-xs",
            text: "Open Printable Report",
            attrs: {
              href: actions.reportUrl(scanId),
              target: "_blank",
              rel: "noopener noreferrer",
            },
          })
        : el("span", {
            className: "slot-tag",
            text: scanId ? "Pending" : "Inspector",
          }),
    ]),
    body,
  ]);
}

export function renderFindingsView(state, actions) {
  const root = document.getElementById("view-findings-root");
  if (!root) return;
  clear(root);

  const selectedSite =
    (state.sites || []).find((s) => s.id === state.selectedSiteId) || null;
  if (!selectedSite) {
    root.appendChild(
      createEmptyState(
        "No Website Selected",
        "Select a registered website to inspect tracked findings, lifecycle transitions, and remediation."
      )
    );
    return;
  }

  const stateSelect = el("select", {
    className: "field-select",
    attrs: { id: "finding-filter-state", "aria-label": "Filter findings by lifecycle state" },
  }, [
    el("option", { text: "All lifecycle states", attrs: { value: "" } }),
    el("option", { text: "new", attrs: { value: "new" } }),
    el("option", { text: "persistent", attrs: { value: "persistent" } }),
    el("option", { text: "reappeared", attrs: { value: "reappeared" } }),
    el("option", { text: "resolved", attrs: { value: "resolved" } }),
  ]);
  stateSelect.value = state.findingFilterState || "";

  const sevSelect = el("select", {
    className: "field-select",
    attrs: { id: "finding-filter-sev", "aria-label": "Filter findings by severity" },
  }, [
    el("option", { text: "All severities", attrs: { value: "" } }),
    ...SEVERITY_ORDER.map((s) =>
      el("option", { text: SEVERITY_LABELS[s], attrs: { value: s } })
    ),
  ]);
  sevSelect.value = state.findingFilterSeverity || "";

  stateSelect.addEventListener("change", () =>
    actions.setFindingFilters({
      lifecycleState: stateSelect.value,
      severity: sevSelect.value,
    })
  );
  sevSelect.addEventListener("change", () =>
    actions.setFindingFilters({
      lifecycleState: stateSelect.value,
      severity: sevSelect.value,
    })
  );

  const allSiteFindings = state.findingsBySite.get(selectedSite.id) || [];
  const filtered = allSiteFindings.filter((f) => {
    if (state.findingFilterState && f.lifecycle_state !== state.findingFilterState) {
      return false;
    }
    if (state.findingFilterSeverity && f.latest_severity !== state.findingFilterSeverity) {
      return false;
    }
    return true;
  });

  let tableContent;
  if (filtered.length === 0) {
    tableContent = createEmptyState(
      "No Matching Findings",
      "Adjust lifecycle/severity filters or run a scan against this website."
    );
  } else {
    const tbody = el("tbody");
    for (const f of filtered) {
      const isSelected = f.id === state.selectedFindingId;
      const inspectBtn = el("button", {
        className: isSelected ? "btn-secondary btn-xs" : "btn-ghost btn-xs",
        text: isSelected ? "Viewing" : "Evidence & Fix",
        attrs: { type: "button" },
      });
      inspectBtn.addEventListener("click", () => actions.selectFinding(f));

      tbody.appendChild(
        el("tr", { className: isSelected ? "is-selected-row" : "" }, [
          el("td", {}, [
            statusBadge(
              SEVERITY_LABELS[f.latest_severity] || f.latest_severity,
              f.latest_severity === "critical" || f.latest_severity === "high"
                ? "critical"
                : f.latest_severity === "medium"
                  ? "warn"
                  : "info"
            ),
          ]),
          el("td", {}, [statusBadge(f.lifecycle_state, lifecycleVariant(f.lifecycle_state))]),
          el("td", {}, [
            el("div", { className: "cell-title", text: f.latest_title }),
            el("div", { className: "muted-text mono-text", text: `${f.rule_id} · ${checkTitle(f.check_id)}` }),
          ]),
          el("td", { className: "mono-text", text: f.affected_resource }),
          el("td", {}, [
            el("div", { className: "mono-num nowrap-text", text: `${f.occurrence_count}× observed` }),
            el("div", {
              className: "muted-text nowrap-text",
              text: `${f.reappearance_count} reappearance${f.reappearance_count === 1 ? "" : "s"}`,
            }),
          ]),
          el("td", { className: "mono-num", text: `Scan #${f.last_seen_scan_id}` }),
          el("td", {}, [inspectBtn]),
        ])
      );
    }

    tableContent = el("div", { className: "table-wrap" }, [
      el("table", { className: "data-table findings-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Severity", attrs: { scope: "col" } }),
            el("th", { text: "Lifecycle", attrs: { scope: "col" } }),
            el("th", { text: "Finding / Rule", attrs: { scope: "col" } }),
            el("th", { text: "Affected Resource", attrs: { scope: "col" } }),
            el("th", { text: "History", attrs: { scope: "col" } }),
            el("th", { text: "Last Seen", attrs: { scope: "col" } }),
            el("th", { text: "Action", attrs: { scope: "col" } }),
          ]),
        ]),
        tbody,
      ]),
    ]);
  }

  const listPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: `Canonical Findings · ${selectedSite.name}` }),
        el("p", {
          className: "panel-caption",
          text: "Fingerprint-tracked across scans. Failed checks never mark open findings as resolved.",
        }),
      ]),
      el("div", { className: "inline-actions" }, [stateSelect, sevSelect]),
    ]),
    tableContent,
  ]);

  const detailPanel = buildFindingDetailPanel(state);

  root.appendChild(el("div", { className: "stacked-views" }, [listPanel, detailPanel]));
}

function buildFindingDetailPanel(state) {
  const body = el("div", { className: "panel-body" });

  if (!state.selectedFindingId) {
    body.appendChild(
      createEmptyState(
        "Select a Finding",
        "Click Evidence & Fix on any finding row to inspect sanitized evidence, Nginx/Apache remediation, and lifecycle events."
      )
    );
  } else if (state.loadingFindingDetail) {
    body.appendChild(createLoadingState("Loading finding evidence and lifecycle history..."));
  } else {
    const detail = state.findingDetail;
    if (!detail) {
      body.appendChild(createEmptyState("Finding Not Found", "Unable to load selected finding detail."));
    } else {
      const f = detail.finding;
      const obs = detail.observation;

      const metaGrid = el("div", { className: "detail-meta-grid" }, [
        el("div", {}, [
          el("span", { className: "field-label", text: "Fingerprint" }),
          el("div", { className: "mono-text", text: f.fingerprint_key }),
        ]),
        el("div", {}, [
          el("span", { className: "field-label", text: "First / Last Seen" }),
          el("div", {
            className: "mono-num",
            text: `Scan #${f.first_seen_scan_id} -> Scan #${f.last_seen_scan_id}`,
          }),
        ]),
        el("div", {}, [
          el("span", { className: "field-label", text: "CVSS v4.0 Classification (FR-20)" }),
          el("div", {
            text:
              obs && obs.is_vulnerability && obs.cvss_v4_score !== null
                ? `${obs.cvss_v4_score} (${obs.cvss_v4_vector || "vector recorded"})`
                : "Configuration posture observation (not a scored CVE/vulnerability)",
          }),
        ]),
      ]);
      body.appendChild(metaGrid);

      if (obs) {
        body.appendChild(el("p", { className: "finding-summary-text", text: obs.summary }));

        const evEntries = Object.entries(obs.evidence || {});
        if (evEntries.length > 0) {
          const dl = el("dl", { className: "evidence-dl" });
          for (const [k, v] of evEntries) {
            const valStr = Array.isArray(v)
              ? v.join(", ")
              : typeof v === "object" && v !== null
                ? JSON.stringify(v)
                : String(v);
            dl.appendChild(el("dt", { text: k }));
            dl.appendChild(el("dd", { className: "mono-text", text: valStr }));
          }
          body.appendChild(
            el("div", { className: "subsection-card" }, [
              el("h3", { className: "subsection-title", text: "Observed Evidence" }),
              dl,
            ])
          );
        }

        const rem = obs.remediation || {};
        const remChildren = [
          el("h3", { className: "subsection-title", text: "Remediation Guidance" }),
          el("p", {
            className: "muted-text",
            text: rem.summary || "Apply recommended server hardening controls.",
          }),
        ];
        for (const [serverName, snippet] of [
          ["Nginx Configuration", rem.nginx],
          ["Apache Configuration", rem.apache],
        ]) {
          if (snippet) {
            const copyBtn = el("button", {
              className: "btn-ghost btn-xs",
              text: "Copy",
              attrs: { type: "button" },
            });
            copyBtn.addEventListener("click", () => copyTextSafe(snippet, copyBtn, "Copy"));
            remChildren.push(
              el("div", { className: "snippet-wrap" }, [
                el("div", { className: "snippet-header" }, [
                  el("span", { className: "field-label", text: serverName }),
                  copyBtn,
                ]),
                el("pre", { className: "code-block", text: String(snippet) }),
              ])
            );
          }
        }
        body.appendChild(el("div", { className: "subsection-card" }, remChildren));
      }

      // Lifecycle History
      const events = detail.events || [];
      const timeline = el("div", { className: "subsection-card" }, [
        el("h3", { className: "subsection-title", text: "Lifecycle Transition Timeline" }),
      ]);
      if (events.length === 0) {
        timeline.appendChild(el("p", { className: "muted-text", text: "No lifecycle transitions recorded." }));
      } else {
        const ul = el("ul", { className: "compact-list" });
        for (const ev of events) {
          ul.appendChild(
            el("li", { className: "compact-item" }, [
              el("div", { className: "compact-item-head" }, [
                statusBadge(
                  `${ev.previous_state || "initial"} -> ${ev.new_state}`,
                  lifecycleVariant(ev.new_state)
                ),
                el("span", { className: "mono-num", text: `Scan #${ev.scan_id}` }),
              ]),
              el("span", { className: "muted-text mono-num", text: formatUtc(ev.created_at) }),
            ])
          );
        }
        timeline.appendChild(ul);
      }
      body.appendChild(timeline);
    }
  }

  return el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: "Finding Evidence, Remediation & Lifecycle" }),
        el("p", {
          className: "panel-caption",
          text: "Server-redacted evidence and Nginx/Apache remediation examples.",
        }),
      ]),
      el("span", { className: "slot-tag", text: "FR-12 / FR-15 / FR-20" }),
    ]),
    body,
  ]);
}

export function renderBatchesView(state, actions) {
  const root = document.getElementById("view-batches-root");
  if (!root) return;
  clear(root);

  const activeVerified = (state.sites || []).filter((s) => s.is_active);
  if (state.draftBatchSiteIds === null) {
    state.draftBatchSiteIds = activeVerified
      .filter((s) => s.verification_status === "verified")
      .map((s) => s.id);
  }
  const selectedIds = new Set(state.draftBatchSiteIds);
  const siteCheckboxes = [];

  const sitePicker = el("div", { className: "check-pill-grid" });
  if (activeVerified.length === 0) {
    sitePicker.appendChild(
      el("p", { className: "muted-text", text: "No active registered sites available for batch execution." })
    );
  } else {
    for (const s of activeVerified) {
      const checked = selectedIds.has(s.id);
      const cb = el("input", {
        attrs: {
          type: "checkbox",
          value: String(s.id),
          ...(checked ? { checked: "checked" } : {}),
        },
      });
      cb.checked = checked;
      cb.addEventListener("change", () => {
        state.draftBatchSiteIds = siteCheckboxes
          .filter((x) => x.cb.checked)
          .map((x) => x.id);
      });
      siteCheckboxes.push({ id: s.id, cb });
      sitePicker.appendChild(
        el("label", { className: "check-pill" }, [
          cb,
          el("span", { text: `${s.name} (${s.verification_status})` }),
        ])
      );
    }
  }

  const workersSelect = el("select", { className: "field-select", attrs: { id: "batch-workers" } }, [
    el("option", { text: "1 worker (sequential)", attrs: { value: "1" } }),
    el("option", { text: "2 workers", attrs: { value: "2" } }),
    el("option", { text: "3 workers", attrs: { value: "3" } }),
    el("option", { text: "4 workers (max)", attrs: { value: "4" } }),
  ]);
  workersSelect.value = state.draftBatchMaxWorkers || "1";
  workersSelect.addEventListener("change", () => {
    state.draftBatchMaxWorkers = workersSelect.value;
  });

  const busy = state.busyActions.has("create-batch");
  const runBtn = el("button", {
    className: "btn-primary",
    text: busy ? "Running Batch Scan..." : "Execute Batch Scan",
    attrs: busyButtonAttrs(state, "create-batch", {
      idleLabel: "Execute Batch Scan",
      busyLabel: "Running Batch Scan...",
      baseDisabled: activeVerified.length === 0,
    }),
  });
  runBtn.addEventListener("click", () => {
    const ids = siteCheckboxes.filter((x) => x.cb.checked).map((x) => x.id);
    actions.runBatchScan({
      site_ids: ids,
      max_workers: Number(workersSelect.value),
    });
  });

  const launcherPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: "Launch Multi-Site Batch Scan" }),
        el("p", {
          className: "panel-caption",
          text: "Failure-isolated parent batch over per-site scans with bounded worker concurrency (1..4).",
        }),
      ]),
      el("span", { className: "slot-tag", text: "POST /api/batches" }),
    ]),
    el("div", { className: "panel-body stacked-sections" }, [
      sitePicker,
      el("div", { className: "toolbar-row" }, [
        el("div", { className: "inline-actions" }, [
          el("label", { className: "field-label", text: "Concurrency", attrs: { for: "batch-workers" } }),
          workersSelect,
        ]),
        runBtn,
      ]),
    ]),
  ]);

  const batches = state.batches || [];
  let batchesContent;
  if (batches.length === 0) {
    batchesContent = createEmptyState("No Batch Runs Recorded", "Launch a batch scan above to inspect per-site outcomes.");
  } else {
    const tbody = el("tbody");
    for (const b of batches) {
      const inspectBtn = el("button", {
        className: state.selectedBatchId === b.id ? "btn-secondary btn-xs" : "btn-ghost btn-xs",
        text: state.selectedBatchId === b.id ? "Inspecting" : "Inspect Items",
        attrs: { type: "button" },
      });
      inspectBtn.addEventListener("click", () => actions.selectBatch(b.id));

      tbody.appendChild(
        el("tr", { className: state.selectedBatchId === b.id ? "is-selected-row" : "" }, [
          el("td", { className: "mono-num", text: `#${b.id}` }),
          el("td", {}, [statusBadge(b.status, scanStatusVariant(b.status))]),
          el("td", {
            className: "mono-num",
            text: `${b.completed_sites_count} ok · ${b.partial_sites_count} partial · ${b.failed_sites_count} failed · ${b.blocked_sites_count} blocked (${b.total_sites_count} total)`,
          }),
          el("td", { className: "mono-num", text: `${b.max_workers}` }),
          el("td", { className: "mono-num", text: formatUtc(b.finished_at || b.created_at) }),
          el("td", {}, [inspectBtn]),
        ])
      );
    }

    batchesContent = el("div", { className: "table-wrap" }, [
      el("table", { className: "data-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Batch", attrs: { scope: "col" } }),
            el("th", { text: "Status", attrs: { scope: "col" } }),
            el("th", { text: "Site Outcomes", attrs: { scope: "col" } }),
            el("th", { text: "Workers", attrs: { scope: "col" } }),
            el("th", { text: "Timestamp (UTC)", attrs: { scope: "col" } }),
            el("th", { text: "Action", attrs: { scope: "col" } }),
          ]),
        ]),
        tbody,
      ]),
    ]);
  }

  const listPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: "Batch History" }),
        el("p", { className: "panel-caption", text: "Ordered newest-first." }),
      ]),
      el("span", { className: "slot-tag", text: `${batches.length} batches` }),
    ]),
    batchesContent,
  ]);

  const siteLookup = makeSiteLookup(state.sites);
  const detailPanel = buildBatchDetailPanel(state, siteLookup, actions);

  root.appendChild(el("div", { className: "stacked-views" }, [launcherPanel, listPanel, detailPanel]));
}

function buildBatchDetailPanel(state, siteLookup, actions) {
  const body = el("div", { className: "panel-body" });
  const detail = state.selectedBatchId ? state.batchDetailCache.get(state.selectedBatchId) : null;

  if (!state.selectedBatchId) {
    body.appendChild(createEmptyState("Select a Batch", "Click Inspect Items above to review per-site outcomes."));
  } else if (state.loadingBatchDetail) {
    body.appendChild(createLoadingState(`Loading batch #${state.selectedBatchId}...`));
  } else if (!detail) {
    body.appendChild(createEmptyState("Batch Detail Unavailable", "Could not load batch details."));
  } else {
    const tbody = el("tbody");
    for (const item of detail.items || []) {
      const site = siteLookup.get(item.site_id);
      tbody.appendChild(
        el("tr", {}, [
          el("td", { className: "mono-num", text: String(item.position + 1) }),
          el("td", { text: site ? site.name : `Site #${item.site_id}` }),
          el("td", {}, [statusBadge(item.status, scanStatusVariant(item.status))]),
          el("td", {}, [buildPostureCell(item.scan)]),
          el("td", {
            className: item.error_code ? "coverage-warn-text" : "muted-text",
            text: item.error_message || item.error_code || "—",
          }),
          el("td", {}, [buildReportLink(item.scan, actions.reportUrl)]),
        ])
      );
    }

    body.appendChild(
      el("div", { className: "table-wrap" }, [
        el("table", { className: "data-table" }, [
          el("thead", {}, [
            el("tr", {}, [
              el("th", { text: "#", attrs: { scope: "col" } }),
              el("th", { text: "Site", attrs: { scope: "col" } }),
              el("th", { text: "Outcome", attrs: { scope: "col" } }),
              el("th", { text: "Posture", attrs: { scope: "col" } }),
              el("th", { text: "Error / Block Detail", attrs: { scope: "col" } }),
              el("th", { text: "Report", attrs: { scope: "col" } }),
            ]),
          ]),
          tbody,
        ]),
      ])
    );
  }

  return el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", {
          className: "panel-title",
          text: state.selectedBatchId ? `Batch #${state.selectedBatchId} Site Outcomes` : "Batch Outcomes",
        }),
        el("p", { className: "panel-caption", text: "One site failing or blocked never halts other batch sites." }),
      ]),
      el("span", { className: "slot-tag", text: "FR-21 Isolation" }),
    ]),
    body,
  ]);
}

export function renderSchedulesView(state, actions) {
  const root = document.getElementById("view-schedules-root");
  if (!root) return;
  clear(root);

  const selectedSite =
    (state.sites || []).find((s) => s.id === state.selectedSiteId) || null;
  const siteLookup = makeSiteLookup(state.sites);
  const existingSchedule = selectedSite
    ? (state.schedules || []).find((sc) => sc.site_id === selectedSite.id) || null
    : null;

  // Configurator for selected site
  let configContent;
  if (!selectedSite) {
    configContent = createEmptyState(
      "Select a Website",
      "Select a website in the top bar to configure its daily UTC monitoring schedule."
    );
  } else {
    let schedDraft = state.draftScheduleBySite.get(selectedSite.id);
    if (!schedDraft) {
      schedDraft = {
        enabled: !existingSchedule || existingSchedule.enabled,
        hour: String(existingSchedule ? existingSchedule.schedule_hour_utc : 0),
        minute: String(existingSchedule ? existingSchedule.schedule_minute_utc : 0),
        interval: String(existingSchedule ? existingSchedule.interval_hours : 24),
        severity: existingSchedule ? existingSchedule.alert_min_severity : "medium",
        notifyOnReappeared: !existingSchedule || existingSchedule.notify_on_reappeared,
      };
      state.draftScheduleBySite.set(selectedSite.id, schedDraft);
    }

    const enabledCb = el("input", {
      attrs: {
        type: "checkbox",
        id: "sched-enabled",
        ...(schedDraft.enabled ? { checked: "checked" } : {}),
      },
    });
    enabledCb.checked = Boolean(schedDraft.enabled);
    enabledCb.addEventListener("change", () => {
      schedDraft.enabled = enabledCb.checked;
    });

    const hourInput = el("input", {
      className: "field-input field-narrow",
      attrs: {
        id: "sched-hour",
        type: "number",
        min: "0",
        max: "23",
      },
    });
    hourInput.value = schedDraft.hour;
    hourInput.addEventListener("input", () => {
      schedDraft.hour = hourInput.value;
    });

    const minInput = el("input", {
      className: "field-input field-narrow",
      attrs: {
        id: "sched-minute",
        type: "number",
        min: "0",
        max: "59",
      },
    });
    minInput.value = schedDraft.minute;
    minInput.addEventListener("input", () => {
      schedDraft.minute = minInput.value;
    });

    const intervalInput = el("input", {
      className: "field-input field-narrow",
      attrs: {
        id: "sched-interval",
        type: "number",
        min: "1",
        max: "168",
      },
    });
    intervalInput.value = schedDraft.interval;
    intervalInput.addEventListener("input", () => {
      schedDraft.interval = intervalInput.value;
    });

    const minSevSelect = el(
      "select",
      { className: "field-select", attrs: { id: "sched-sev" } },
      SEVERITY_ORDER.map((s) =>
        el("option", { text: SEVERITY_LABELS[s], attrs: { value: s } })
      )
    );
    minSevSelect.value = schedDraft.severity;
    minSevSelect.addEventListener("change", () => {
      schedDraft.severity = minSevSelect.value;
    });

    const reappearedCb = el("input", {
      attrs: {
        type: "checkbox",
        id: "sched-reappeared",
        ...(schedDraft.notifyOnReappeared ? { checked: "checked" } : {}),
      },
    });
    reappearedCb.checked = Boolean(schedDraft.notifyOnReappeared);
    reappearedCb.addEventListener("change", () => {
      schedDraft.notifyOnReappeared = reappearedCb.checked;
    });

    const schedBusyKey = `save-schedule:${selectedSite.id}`;
    const saving = state.busyActions.has(schedBusyKey);
    const saveBtn = el("button", {
      className: "btn-primary",
      text: saving ? "Saving..." : "Save Schedule",
      attrs: busyButtonAttrs(state, schedBusyKey, {
        type: "submit",
        idleLabel: "Save Schedule",
        busyLabel: "Saving...",
      }),
    });

    const form = el("form", { className: "inline-form-grid" }, [
      el("label", { className: "checkbox-label" }, [enabledCb, el("span", { text: "Schedule Enabled" })]),
      el("div", { className: "field-group" }, [
        el("label", { className: "field-label", text: "UTC Hour (0-23)", attrs: { for: "sched-hour" } }),
        hourInput,
      ]),
      el("div", { className: "field-group" }, [
        el("label", { className: "field-label", text: "UTC Min (0-59)", attrs: { for: "sched-minute" } }),
        minInput,
      ]),
      el("div", { className: "field-group" }, [
        el("label", { className: "field-label", text: "Interval (hrs)", attrs: { for: "sched-interval" } }),
        intervalInput,
      ]),
      el("div", { className: "field-group" }, [
        el("label", { className: "field-label", text: "Alert Threshold", attrs: { for: "sched-sev" } }),
        minSevSelect,
      ]),
      el("label", { className: "checkbox-label" }, [reappearedCb, el("span", { text: "Alert on reappeared" })]),
      saveBtn,
    ]);

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      actions.saveSiteSchedule(selectedSite.id, {
        enabled: enabledCb.checked,
        schedule_hour_utc: Number(hourInput.value),
        schedule_minute_utc: Number(minInput.value),
        interval_hours: Number(intervalInput.value),
        alert_min_severity: minSevSelect.value,
        notify_on_reappeared: reappearedCb.checked,
      });
    });

    configContent = el("div", { className: "panel-body" }, [form]);
  }

  const configPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", {
          className: "panel-title",
          text: selectedSite ? `Configure Schedule · ${selectedSite.name}` : "Configure Schedule",
        }),
        el("p", {
          className: "panel-caption",
          text: "Default cadence is daily UTC monitoring (24h interval, configurable 1..168h).",
        }),
      ]),
      el("span", { className: "slot-tag", text: "PUT /api/sites/{id}/schedule" }),
    ]),
    configContent,
  ]);

  const runningDue = state.busyActions.has("run-due-schedules");
  const runDueBtn = el("button", {
    className: "btn-secondary btn-xs",
    text: runningDue ? "Running Due..." : "Run Due Schedules Now",
    attrs: busyButtonAttrs(state, "run-due-schedules", {
      idleLabel: "Run Due Schedules Now",
      busyLabel: "Running Due...",
    }),
  });
  runDueBtn.addEventListener("click", () => actions.runDueSchedules());

  let listContent;
  const schedules = state.schedules || [];
  if (schedules.length === 0) {
    listContent = createEmptyState("No Schedules Configured", "Configure a site schedule above to automate monitoring.");
  } else {
    const tbody = el("tbody");
    for (const sc of schedules) {
      const site = siteLookup.get(sc.site_id);
      const hh = String(sc.schedule_hour_utc).padStart(2, "0");
      const mm = String(sc.schedule_minute_utc).padStart(2, "0");
      tbody.appendChild(
        el("tr", { className: sc.site_id === state.selectedSiteId ? "is-selected-row" : "" }, [
          el("td", { text: site ? site.name : `Site #${sc.site_id}` }),
          el("td", {}, [statusBadge(sc.enabled ? "Enabled" : "Paused", sc.enabled ? "ok" : "neutral")]),
          el("td", { className: "mono-num", text: `${hh}:${mm} UTC (every ${sc.interval_hours}h)` }),
          el("td", { text: `>= ${SEVERITY_LABELS[sc.alert_min_severity] || sc.alert_min_severity}` }),
          el("td", { className: "mono-num", text: formatUtc(sc.next_run_at) }),
          el("td", {}, [statusBadge(sc.last_run_status, scanStatusVariant(sc.last_run_status))]),
          el("td", {
            className: sc.last_error_code ? "coverage-warn-text" : "muted-text",
            text: sc.last_error_message || sc.last_error_code || "—",
          }),
        ])
      );
    }

    listContent = el("div", { className: "table-wrap" }, [
      el("table", { className: "data-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Site", attrs: { scope: "col" } }),
            el("th", { text: "State", attrs: { scope: "col" } }),
            el("th", { text: "Cadence", attrs: { scope: "col" } }),
            el("th", { text: "Alert Policy", attrs: { scope: "col" } }),
            el("th", { text: "Next Run (UTC)", attrs: { scope: "col" } }),
            el("th", { text: "Last Status", attrs: { scope: "col" } }),
            el("th", { text: "Last Error", attrs: { scope: "col" } }),
          ]),
        ]),
        tbody,
      ]),
    ]);
  }

  const listPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: "Persisted Site Schedules" }),
        el("p", { className: "panel-caption", text: "Ordered by next due UTC execution timestamp." }),
      ]),
      runDueBtn,
    ]),
    listContent,
  ]);

  root.appendChild(el("div", { className: "stacked-views" }, [configPanel, listPanel]));
}

export function renderAlertsView(state, actions) {
  const root = document.getElementById("view-alerts-root");
  if (!root) return;
  clear(root);

  const siteLookup = makeSiteLookup(state.sites);
  const regressions = state.regressions || [];
  const notifications = state.notifications || [];

  // Regression Events Panel
  let regBody;
  if (regressions.length === 0) {
    regBody = createEmptyState(
      "No Regression Alerts Recorded",
      "Persisted regression alerts and deduplication records appear here after completed or partial scans."
    );
  } else {
    const tbody = el("tbody");
    for (const r of regressions) {
      const site = siteLookup.get(r.site_id);
      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, [
            statusBadge(
              SEVERITY_LABELS[r.severity] || r.severity,
              r.severity === "critical" || r.severity === "high" ? "critical" : "warn"
            ),
          ]),
          el("td", { text: r.event_type }),
          el("td", {}, [
            el("div", { className: "cell-title", text: r.title }),
            el("div", { className: "muted-text mono-text", text: r.affected_resource }),
          ]),
          el("td", { text: site ? site.name : `Site #${r.site_id}` }),
          el("td", { className: "mono-num", text: `Scan #${r.scan_id}` }),
          el("td", {}, [
            statusBadge(r.dedup_suppressed ? "Suppressed" : "Alert Queued", r.dedup_suppressed ? "neutral" : "info"),
          ]),
          el("td", { className: "mono-num", text: formatUtc(r.created_at) }),
        ])
      );
    }

    regBody = el("div", { className: "table-wrap" }, [
      el("table", { className: "data-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Severity", attrs: { scope: "col" } }),
            el("th", { text: "Event", attrs: { scope: "col" } }),
            el("th", { text: "Finding / Resource", attrs: { scope: "col" } }),
            el("th", { text: "Site", attrs: { scope: "col" } }),
            el("th", { text: "Scan", attrs: { scope: "col" } }),
            el("th", { text: "Dedup", attrs: { scope: "col" } }),
            el("th", { text: "Timestamp (UTC)", attrs: { scope: "col" } }),
          ]),
        ]),
        tbody,
      ]),
    ]);
  }

  const regPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: "Regression Event Stream" }),
        el("p", {
          className: "panel-caption",
          text: "Daily alert deduplication suppresses repeated notifications for unchanged persistent findings.",
        }),
      ]),
      el("span", { className: "slot-tag", text: `${regressions.length} events` }),
    ]),
    regBody,
  ]);

  // Notification Outbox Panel
  const dispatching = state.busyActions.has("dispatch-notifications");
  const dispatchBtn = el("button", {
    className: "btn-secondary btn-xs",
    text: dispatching ? "Dispatching..." : "Dispatch Pending Outbox",
    attrs: busyButtonAttrs(state, "dispatch-notifications", {
      idleLabel: "Dispatch Pending Outbox",
      busyLabel: "Dispatching...",
    }),
  });
  dispatchBtn.addEventListener("click", () => actions.dispatchNotifications());

  let notifBody;
  if (notifications.length === 0) {
    notifBody = createEmptyState(
      "Outbox Empty",
      "No SMTP regression notifications have been queued."
    );
  } else {
    const expandedIds = state.expandedNotificationIds || new Set();
    const tbody = el("tbody");
    for (const n of notifications) {
      const site = siteLookup.get(n.site_id);
      const badgeVar =
        n.status === "sent" ? "ok" : n.status === "failed" ? "critical" : "warn";
      const isExpanded = expandedIds.has(n.id);
      const bodyRowId = `notif-body-${n.id}`;
      const hasBodyText = typeof n.body_text === "string" && n.body_text.length > 0;
      const toggleBodyBtn = el("button", {
        className: isExpanded ? "btn-secondary btn-xs" : "btn-ghost btn-xs",
        text: isExpanded ? "Hide Body" : "View Body",
        attrs: {
          type: "button",
          "aria-expanded": isExpanded ? "true" : "false",
          ...(isExpanded && hasBodyText ? { "aria-controls": bodyRowId } : {}),
          ...(hasBodyText ? {} : { disabled: "disabled" }),
        },
      });
      toggleBodyBtn.addEventListener("click", () => actions.toggleNotificationBody(n.id));

      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, [statusBadge(n.status, badgeVar)]),
          el("td", { text: site ? site.name : `Site #${n.site_id}` }),
          el("td", { className: "mono-text nowrap-text", text: n.recipient }),
          el("td", { text: n.subject }),
          el("td", { className: "mono-num", text: `${n.attempt_count}/${n.max_attempts}` }),
          el("td", {
            className: n.last_error_code ? "coverage-warn-text" : "muted-text",
            text: n.last_error_message || n.last_error_code || formatUtc(n.sent_at || n.created_at),
          }),
          el("td", {}, [toggleBodyBtn]),
        ])
      );

      if (isExpanded && hasBodyText) {
        tbody.appendChild(
          el("tr", { className: "notif-body-row", attrs: { id: bodyRowId } }, [
            el("td", { attrs: { colspan: "7" } }, [
              el("pre", { className: "code-block notif-body-pre", text: n.body_text }),
            ]),
          ])
        );
      }
    }

    notifBody = el("div", { className: "table-wrap" }, [
      el("table", { className: "data-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Status", attrs: { scope: "col" } }),
            el("th", { text: "Site", attrs: { scope: "col" } }),
            el("th", { text: "Recipient", attrs: { scope: "col" } }),
            el("th", { text: "Subject", attrs: { scope: "col" } }),
            el("th", { text: "Attempts", attrs: { scope: "col" } }),
            el("th", { text: "Sent / Error Detail", attrs: { scope: "col" } }),
            el("th", { text: "Message", attrs: { scope: "col" } }),
          ]),
        ]),
        tbody,
      ]),
    ]);
  }

  const notifPanel = el("article", { className: "panel" }, [
    el("header", { className: "panel-header" }, [
      el("div", {}, [
        el("h2", { className: "panel-title", text: "Notification Outbox" }),
        el("p", { className: "panel-caption", text: "Local SMTP dispatch records without credentials." }),
      ]),
      dispatchBtn,
    ]),
    notifBody,
  ]);

  root.appendChild(el("div", { className: "stacked-views" }, [regPanel, notifPanel]));
}
