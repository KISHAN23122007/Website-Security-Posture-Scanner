"use strict";

/**
 * Group 6C Phase 2 — Dashboard Application Coordinator.
 * Manages in-memory state, bounded concurrency synchronization, error/notice banners,
 * duplicate-submission guards, and view routing without persistent secret storage.
 */

import { api, mapWithConcurrency } from "/static/api.js";
import { clear, el, formatErrorBannerText } from "/static/dom.js";
import { resetChartAnimationSignatures } from "/static/charts.js";
import {
  renderAlertsView,
  renderAnalyticsView,
  renderBatchesView,
  renderFindingsView,
  renderOverview,
  renderScansView,
  renderSchedulesView,
  renderWebsitesView,
} from "/static/views.js";

const VALID_VIEWS = new Set([
  "overview",
  "analytics",
  "websites",
  "scans",
  "findings",
  "batches",
  "schedules",
  "alerts",
]);

function initDashboard() {
  const shell = document.getElementById("app-shell");
  const sidebarEl = document.getElementById("sidebar");
  const workspaceEl = document.getElementById("workspace");
  const sidebarToggleBtn = document.getElementById("sidebar-toggle-btn");
  const mobileMenuBtn = document.getElementById("mobile-menu-btn");
  const backdrop = document.getElementById("sidebar-backdrop");
  const pageTitleEl = document.getElementById("page-title");
  const pageSubtitleEl = document.getElementById("page-subtitle");
  const siteSelectEl = document.getElementById("site-selector");
  const refreshBtn = document.getElementById("refresh-dashboard-btn");
  const bannerEl = document.getElementById("status-banner");
  const severityScopeBtn = document.getElementById("overview-severity-scope-btn");
  const navButtons = Array.from(document.querySelectorAll(".nav-item[data-view]"));
  const viewPanels = Array.from(document.querySelectorAll(".view-panel[data-view-panel]"));

  if (!shell || !pageTitleEl || !pageSubtitleEl || navButtons.length === 0) {
    return;
  }

  const state = {
    activeView: "overview",
    includeInactive: false,
    sites: [],
    pendingDeactivateSiteId: null,
    kpiSignature: null,
    activitySignature: null,
    selectedSiteId: null,
    selectedScanId: null,
    selectedFindingId: null,
    selectedBatchId: null,
    scansBySite: new Map(),
    findingsBySite: new Map(),
    challengesBySite: new Map(),
    scanChecksCache: new Map(),
    scanObservationsCache: new Map(),
    batchDetailCache: new Map(),
    batches: [],
    schedules: [],
    regressions: [],
    notifications: [],
    findingFilterState: "",
    findingFilterSeverity: "",
    overviewSeverityScope: "site",
    trendRange: "30d",
    ephemeralChallengeIssuance: null,
    findingDetail: null,
    draftRegisterSite: { name: "", targetUrl: "", requestLocalLab: false },
    draftChallengeMethod: "dns_txt",
    draftScanChecksBySite: new Map(),
    draftScanSupersedeBySite: new Map(),
    draftBatchSiteIds: null,
    draftBatchMaxWorkers: "1",
    draftScheduleBySite: new Map(),
    expandedNotificationIds: new Set(),
    loadingOverview: true,
    loadingScanDetail: false,
    loadingFindingDetail: false,
    loadingBatchDetail: false,
    busyActions: new Set(),
    banner: null,
  };

  function showBanner(kind, message) {
    state.banner = { kind, message };
    renderBanner();
  }

  function clearBanner() {
    state.banner = null;
    renderBanner();
  }

  function renderBanner() {
    if (!bannerEl) return;
    clear(bannerEl);
    if (!state.banner) {
      bannerEl.hidden = true;
      return;
    }
    bannerEl.hidden = false;
    bannerEl.className = `status-banner status-banner-${state.banner.kind}`;
    const closeBtn = el("button", {
      className: "btn-ghost btn-xs",
      text: "Dismiss",
      attrs: { type: "button" },
    });
    closeBtn.addEventListener("click", clearBanner);
    bannerEl.appendChild(el("span", { className: "banner-msg", text: state.banner.message }));
    bannerEl.appendChild(closeBtn);
  }

  function syncSiteSelector() {
    if (!siteSelectEl) return;
    clear(siteSelectEl);

    if (state.sites.length === 0) {
      siteSelectEl.appendChild(
        el("option", { text: "No sites registered", attrs: { value: "" } })
      );
      siteSelectEl.disabled = true;
      return;
    }

    siteSelectEl.disabled = false;
    for (const site of state.sites) {
      const label = site.is_active ? site.name : `${site.name} (inactive)`;
      siteSelectEl.appendChild(
        el("option", {
          text: label,
          attrs: { value: String(site.id) },
        })
      );
    }

    if (state.selectedSiteId !== null) {
      siteSelectEl.value = String(state.selectedSiteId);
    }
  }

  function renderCurrentView() {
    syncSiteSelector();
    renderBanner();

    switch (state.activeView) {
      case "overview":
        renderOverview(state, actions);
        break;
      case "analytics":
        renderAnalyticsView(state, actions);
        break;
      case "websites":
        renderWebsitesView(state, actions);
        break;
      case "scans":
        renderScansView(state, actions);
        break;
      case "findings":
        renderFindingsView(state, actions);
        break;
      case "batches":
        renderBatchesView(state, actions);
        break;
      case "schedules":
        renderSchedulesView(state, actions);
        break;
      case "alerts":
        renderAlertsView(state, actions);
        break;
      default:
        renderOverview(state, actions);
    }
  }

  function syncBusyButtons() {
    const busyButtons = document.querySelectorAll("button[data-busy-key]");
    for (const btn of busyButtons) {
      const key = btn.dataset.busyKey;
      const busy = Boolean(key && state.busyActions.has(key));
      const baseDisabled = btn.dataset.busyBaseDisabled === "true";
      btn.disabled = busy || baseDisabled;
      if (btn.dataset.busyLabel && btn.dataset.idleLabel) {
        btn.textContent = busy ? btn.dataset.busyLabel : btn.dataset.idleLabel;
      }
    }
  }

  async function withBusyAction(actionKey, fn) {
    if (state.busyActions.has(actionKey)) {
      return;
    }
    state.busyActions.add(actionKey);
    syncBusyButtons();
    try {
      return await fn();
    } finally {
      state.busyActions.delete(actionKey);
      syncBusyButtons();
    }
  }

  async function loadSiteAuxiliaryData(siteId) {
    if (!siteId) return;
    const site = state.sites.find((s) => s.id === siteId);
    const tasks = [
      api.listSiteScans(siteId).then((res) => {
        state.scansBySite.set(siteId, res.scans || []);
      }),
      api.listSiteFindings(siteId).then((res) => {
        state.findingsBySite.set(siteId, res.findings || []);
      }),
    ];
    if (site && !site.is_local_lab) {
      tasks.push(
        api.listSiteChallenges(siteId).then((res) => {
          state.challengesBySite.set(siteId, res.challenges || []);
        })
      );
    }
    await Promise.allSettled(tasks);
  }

  async function loadScanDetail(scanId) {
    if (!scanId) return;
    state.selectedScanId = scanId;
    state.loadingScanDetail = true;
    renderCurrentView();
    try {
      const checksResp = await api.listScanChecks(scanId);
      state.scanChecksCache.set(scanId, checksResp);
    } catch (err) {
      showBanner("error", formatErrorBannerText(err));
    } finally {
      state.loadingScanDetail = false;
      renderCurrentView();
    }
  }

  async function loadFindingDetail(finding) {
    if (!finding) return;
    state.selectedFindingId = finding.id;
    state.loadingFindingDetail = true;
    renderCurrentView();
    try {
      const [eventsResp, obsResp] = await Promise.all([
        api.getFindingEvents(finding.id),
        state.scanObservationsCache.has(finding.last_seen_scan_id)
          ? Promise.resolve({
              observations: state.scanObservationsCache.get(finding.last_seen_scan_id),
            })
          : api.listScanObservations(finding.last_seen_scan_id),
      ]);
      const observations = obsResp.observations || [];
      state.scanObservationsCache.set(finding.last_seen_scan_id, observations);
      const matched =
        observations.find(
          (o) =>
            o.finding_record_id === finding.id ||
            o.fingerprint_key === finding.fingerprint_key
        ) || null;
      state.findingDetail = {
        finding: eventsResp.finding || finding,
        events: eventsResp.events || [],
        observation: matched,
      };
    } catch (err) {
      state.findingDetail = null;
      showBanner("error", formatErrorBannerText(err));
    } finally {
      state.loadingFindingDetail = false;
      renderCurrentView();
    }
  }

  async function loadBatchDetail(batchId) {
    if (!batchId) return;
    state.selectedBatchId = batchId;
    state.loadingBatchDetail = true;
    renderCurrentView();
    try {
      const detail = await api.getBatch(batchId);
      state.batchDetailCache.set(batchId, detail);
    } catch (err) {
      showBanner("error", formatErrorBannerText(err));
    } finally {
      state.loadingBatchDetail = false;
      renderCurrentView();
    }
  }

  function setRefreshBusy(busy) {
    if (!refreshBtn) return;
    refreshBtn.disabled = busy;
    refreshBtn.classList.toggle("is-loading", busy);
    refreshBtn.setAttribute("aria-busy", busy ? "true" : "false");
    const label = refreshBtn.querySelector(".btn-label");
    if (label) {
      label.textContent = busy ? "Refreshing" : "Refresh";
    }
  }

  async function refreshAllData() {
    state.loadingOverview = true;
    setRefreshBusy(true);
    renderCurrentView();

    const requests = [
      ["sites", () => api.listSites(state.includeInactive)],
      ["regressions", () => api.listRegressions({ limit: 100 })],
      ["schedules", () => api.listSchedules(100)],
      ["batches", () => api.listBatches(50)],
      ["notifications", () => api.listNotifications({ limit: 100 })],
    ];
    const results = await Promise.allSettled(requests.map(([, run]) => run()));
    const failures = [];
    const payload = {};
    results.forEach((result, index) => {
      const key = requests[index][0];
      if (result.status === "fulfilled") {
        payload[key] = result.value;
      } else {
        failures.push(`${key}: ${formatErrorBannerText(result.reason)}`);
      }
    });

    if (payload.sites) state.sites = payload.sites.sites || [];
    if (payload.regressions) state.regressions = payload.regressions.regressions || [];
    if (payload.schedules) state.schedules = payload.schedules.schedules || [];
    if (payload.batches) state.batches = payload.batches.batches || [];
    if (payload.notifications) {
      state.notifications = payload.notifications.notifications || [];
    }

    try {
      if (
        state.selectedSiteId === null ||
        !state.sites.some((s) => s.id === state.selectedSiteId)
      ) {
        const firstActive = state.sites.find((s) => s.is_active) || state.sites[0] || null;
        state.selectedSiteId = firstActive ? firstActive.id : null;
        state.selectedScanId = null;
        state.selectedFindingId = null;
        state.findingDetail = null;
        state.pendingDeactivateSiteId = null;
      }

      if (state.sites.length > 0 && payload.sites) {
        await mapWithConcurrency(state.sites, 4, (site) => loadSiteAuxiliaryData(site.id));
      }

      if (state.selectedSiteId !== null && state.selectedScanId === null) {
        const siteScans = state.scansBySite.get(state.selectedSiteId) || [];
        if (siteScans.length > 0) {
          state.selectedScanId = siteScans[0].id;
          if (!state.scanChecksCache.has(state.selectedScanId)) {
            const detail = await api.listScanChecks(state.selectedScanId);
            state.scanChecksCache.set(state.selectedScanId, detail);
          }
        }
      }

      if (state.batches.length > 0 && state.selectedBatchId === null) {
        state.selectedBatchId = state.batches[0].id;
        if (!state.batchDetailCache.has(state.selectedBatchId)) {
          const bDetail = await api.getBatch(state.selectedBatchId);
          state.batchDetailCache.set(state.selectedBatchId, bDetail);
        }
      }
    } catch (err) {
      failures.push(formatErrorBannerText(err));
    } finally {
      state.loadingOverview = false;
      setRefreshBusy(false);
      renderCurrentView();
    }

    if (failures.length > 0) {
      showBanner("error", `Some data could not refresh. ${failures.join(" | ")}`);
    }
  }

  let drawerReturnFocus = null;

  function setMobileDrawer(open) {
    const wasOpen = shell.classList.contains("is-mobile-open");
    shell.classList.toggle("is-mobile-open", open);
    if (mobileMenuBtn) {
      mobileMenuBtn.setAttribute("aria-expanded", open ? "true" : "false");
    }
    if (backdrop) {
      backdrop.hidden = !open;
    }
    if (workspaceEl) {
      workspaceEl.inert = open;
    }
    if (open && !wasOpen) {
      drawerReturnFocus = document.activeElement;
      const firstItem = sidebarEl ? sidebarEl.querySelector("button") : null;
      if (firstItem) {
        firstItem.focus();
      }
    } else if (!open && wasOpen) {
      if (drawerReturnFocus && typeof drawerReturnFocus.focus === "function") {
        drawerReturnFocus.focus();
      } else if (mobileMenuBtn) {
        mobileMenuBtn.focus();
      }
      drawerReturnFocus = null;
    }
  }

  let hasActivatedView = false;


  function activateView(viewId, updateHash = true) {
    const targetView = VALID_VIEWS.has(viewId) ? viewId : "overview";
    // hashchange and popstate can both fire for one history traversal. Ignore
    // the second notification so a single activation produces one animation.
    if (hasActivatedView && targetView === state.activeView) {
      return;
    }
    state.activeView = targetView;

    navButtons.forEach((btn) => {
      const isMatch = btn.dataset.view === targetView;
      btn.classList.toggle("is-active", isMatch);
      if (isMatch) {
        btn.setAttribute("aria-current", "page");
        pageTitleEl.textContent = btn.dataset.title || "Overview";
        pageSubtitleEl.textContent = btn.dataset.subtitle || "";
      } else {
        btn.removeAttribute("aria-current");
      }
    });

    viewPanels.forEach((panel) => {
      const isMatch = panel.dataset.viewPanel === targetView;
      panel.hidden = !isMatch;
      panel.classList.toggle("is-active", isMatch);
    });

    if (updateHash && window.location.hash !== `#${targetView}`) {
      // pushState makes dashboard tabs participate in browser Back/Forward.
      window.history.pushState(null, "", `#${targetView}`);
    }

    setMobileDrawer(false);
    // Chart nodes are rebuilt by renderCurrentView. Reset only the data
    // signatures so unchanged data still receives its normal entrance animation.
    if (hasActivatedView) {
      resetChartAnimationSignatures();
    }
    renderCurrentView();
    document.title = `${pageTitleEl.textContent || "Overview"} · Cehpoint Posture Console`;
    if (hasActivatedView) {
      pageTitleEl.focus({ preventScroll: true });
    }
    hasActivatedView = true;
  }

  const actions = {
    reportUrl: (scanId) => api.printableReportUrl(scanId),
    navigate: (viewId) => activateView(viewId, true),
    showValidationError: (message) => showBanner("error", message),

    setTrendRange: (range) => {
      state.trendRange = range === "all" || range === "90d" ? range : "30d";
      renderCurrentView();
    },

    toggleNotificationBody: (notificationId) => {
      if (state.expandedNotificationIds.has(notificationId)) {
        state.expandedNotificationIds.delete(notificationId);
      } else {
        state.expandedNotificationIds.add(notificationId);
      }
      renderCurrentView();
    },

    selectSite: async (siteId) => {
      state.pendingDeactivateSiteId = null;
      if (state.selectedSiteId !== siteId) {
        state.selectedSiteId = siteId;
        state.selectedScanId = null;
        state.selectedFindingId = null;
        state.findingDetail = null;
        state.ephemeralChallengeIssuance = null;
      }
      renderCurrentView();
      try {
        await loadSiteAuxiliaryData(siteId);
        const siteScans = state.scansBySite.get(siteId) || [];
        if (siteScans.length > 0) {
          await loadScanDetail(siteScans[0].id);
        } else {
          renderCurrentView();
        }
      } catch (err) {
        showBanner("error", formatErrorBannerText(err));
      }
    },

    inspectScan: async (siteId, scanId) => {
      state.selectedSiteId = siteId;
      activateView("scans", true);
      await loadScanDetail(scanId);
    },

    inspectFinding: async (siteId, findingId) => {
      state.selectedSiteId = siteId;
      activateView("findings", true);
      const list = state.findingsBySite.get(siteId) || [];
      const found = list.find((item) => item.id === findingId);
      if (found) {
        await loadFindingDetail(found);
      }
    },

    setIncludeInactive: async (includeInactive) => {
      state.includeInactive = Boolean(includeInactive);
      await refreshAllData();
    },

    registerSite: (payload) =>
      withBusyAction("register-site", async () => {
        try {
          const created = await api.registerSite(payload);
          state.selectedSiteId = created.id;
          state.ephemeralChallengeIssuance = null;
          state.draftRegisterSite = { name: "", targetUrl: "", requestLocalLab: false };
          showBanner(
            "success",
            `Registered ${created.name} (${created.normalized_origin}). Verification status: ${created.verification_status}.`
          );
          await refreshAllData();
        } catch (err) {
          showBanner("error", formatErrorBannerText(err));
        }
      }),

    deactivateSite: (siteId) => {
      if (state.pendingDeactivateSiteId !== siteId) {
        state.pendingDeactivateSiteId = siteId;
        showBanner(
          "info",
          "Select Confirm Deactivate to soft-delete this site. Scan history and reports are kept."
        );
        renderCurrentView();
        return Promise.resolve();
      }
      return withBusyAction(`delete:${siteId}`, async () => {
        try {
          const updated = await api.softDeleteSite(siteId);
          state.pendingDeactivateSiteId = null;
          showBanner("info", `Deactivated ${updated.name}; scan history and reports remain preserved.`);
          await refreshAllData();
        } catch (err) {
          showBanner("error", formatErrorBannerText(err));
        }
      });
    },

    reactivateSite: (siteId) =>
      withBusyAction(`reactivate:${siteId}`, async () => {
        try {
          const updated = await api.reactivateSite(siteId);
          showBanner(
            "info",
            `Reactivated ${updated.name}. Verification status: ${updated.verification_status}.`
          );
          await refreshAllData();
        } catch (err) {
          showBanner("error", formatErrorBannerText(err));
        }
      }),

    issueChallenge: (siteId, method) =>
      withBusyAction(`issue-challenge:${siteId}`, async () => {
        try {
          const issuance = await api.issueChallenge(siteId, { method });
          state.ephemeralChallengeIssuance = issuance;
          showBanner(
            "info",
            `Issued one-time ${method} challenge #${issuance.challenge.id}. Publish the token and verify.`
          );
          await loadSiteAuxiliaryData(siteId);
          renderCurrentView();
        } catch (err) {
          showBanner("error", formatErrorBannerText(err));
        }
      }),

    dismissChallengeToken: () => {
      state.ephemeralChallengeIssuance = null;
      renderCurrentView();
    },

    verifyChallenge: (siteId, challengeId) =>
      withBusyAction(`verify:${challengeId}`, async () => {
        try {
          const attempt = await api.verifyChallenge(challengeId);
          if (attempt.verified) {
            state.ephemeralChallengeIssuance = null;
            showBanner(
              "success",
              `Ownership verified for ${attempt.site.name}. Authorized scans are now unlocked.`
            );
          } else {
            showBanner(
              "error",
              `Verification failed (${attempt.error_code || "unverified"}): ${attempt.error_detail || "Check challenge placement."}`
            );
          }
          await refreshAllData();
        } catch (err) {
          showBanner("error", formatErrorBannerText(err));
        }
      }),

    runQuickScan: (siteId) => actions.runConfiguredScan(siteId, {}),

    runConfiguredScan: (siteId, payload) => {
      if (Array.isArray(payload.requested_checks) && payload.requested_checks.length === 0) {
        showBanner("error", "Select at least one check module before starting a scan.");
        return;
      }
      return withBusyAction(`scan:${siteId}`, async () => {
        try {
          const outcome = await api.triggerSiteScan(siteId, {
            profile: "basic",
            requested_checks: payload.requested_checks ?? null,
            supersede_pending: Boolean(payload.supersede_pending),
          });
          const scan = outcome.scan;
          state.selectedSiteId = siteId;
          state.selectedScanId = scan.id;
          state.scanChecksCache.set(scan.id, {
            scan_id: scan.id,
            status: scan.status,
            posture_score: scan.posture_score,
            posture_status: scan.posture_status,
            coverage: scan.coverage,
            checks: outcome.checks,
          });
          showBanner(
            scan.is_complete_coverage ? "success" : "info",
            scan.is_complete_coverage
              ? `Scan #${scan.id} completed (${scan.posture_score}/100 · ${scan.posture_status}).`
              : `Scan #${scan.id} finished as '${scan.status}' (Unscored due to incomplete check coverage).`
          );
          await refreshAllData();
        } catch (err) {
          showBanner("error", formatErrorBannerText(err));
        }
      });
    },

    selectScan: (scanId) => loadScanDetail(scanId),

    setFindingFilters: ({ lifecycleState, severity }) => {
      state.findingFilterState = lifecycleState;
      state.findingFilterSeverity = severity;
      renderCurrentView();
    },

    selectFinding: (finding) => loadFindingDetail(finding),

    runBatchScan: (payload) => {
      if (!payload.site_ids || payload.site_ids.length === 0) {
        showBanner("error", "Select at least one site to launch a batch scan.");
        return;
      }
      return withBusyAction("create-batch", async () => {
        try {
          const detail = await api.createBatch({
            site_ids: payload.site_ids,
            profile: "basic",
            max_workers: payload.max_workers || 1,
          });
          state.selectedBatchId = detail.batch.id;
          state.batchDetailCache.set(detail.batch.id, detail);
          showBanner(
            "success",
            `Batch #${detail.batch.id} finished (${detail.batch.status}): ${detail.batch.completed_sites_count} completed, ${detail.batch.failed_sites_count} failed, ${detail.batch.blocked_sites_count} blocked.`
          );
          await refreshAllData();
        } catch (err) {
          showBanner("error", formatErrorBannerText(err));
        }
      });
    },

    selectBatch: (batchId) => loadBatchDetail(batchId),

    saveSiteSchedule: (siteId, payload) =>
      withBusyAction(`save-schedule:${siteId}`, async () => {
        try {
          const saved = await api.configureSiteSchedule(siteId, payload);
          state.draftScheduleBySite.delete(siteId);
          showBanner(
            "success",
            `Saved monitoring schedule for Site #${siteId} (next run ${saved.next_run_at}).`
          );
          await refreshAllData();
        } catch (err) {
          showBanner("error", formatErrorBannerText(err));
        }
      }),

    runDueSchedules: () =>
      withBusyAction("run-due-schedules", async () => {
        try {
          const cycle = await api.runDueSchedules({ limit: 20, dispatch_notifications: true });
          showBanner(
            "info",
            `Due schedule cycle executed: ${cycle.due_count} due (${cycle.completed_count} completed, ${cycle.failed_count} failed, ${cycle.blocked_count} blocked).`
          );
          await refreshAllData();
        } catch (err) {
          showBanner("error", formatErrorBannerText(err));
        }
      }),

    dispatchNotifications: () =>
      withBusyAction("dispatch-notifications", async () => {
        try {
          const outcome = await api.dispatchNotifications(20);
          showBanner(
            "info",
            outcome.skipped_disabled
              ? "SMTP dispatch is disabled in backend configuration."
              : `Notification dispatch attempted ${outcome.attempted_count}: ${outcome.sent_count} sent, ${outcome.retry_scheduled_count} retried, ${outcome.failed_count} failed.`
          );
          await refreshAllData();
        } catch (err) {
          showBanner("error", formatErrorBannerText(err));
        }
      }),
  };

  if (sidebarToggleBtn) {
    sidebarToggleBtn.addEventListener("click", () => {
      const collapsed = shell.classList.toggle("is-collapsed");
      sidebarToggleBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
      sidebarToggleBtn.setAttribute(
        "aria-label",
        collapsed ? "Expand navigation sidebar" : "Collapse navigation sidebar"
      );
      sidebarToggleBtn.setAttribute(
        "title",
        collapsed ? "Expand navigation" : "Collapse navigation"
      );
    });
  }

  if (mobileMenuBtn) {
    mobileMenuBtn.addEventListener("click", () => {
      const isOpen = shell.classList.contains("is-mobile-open");
      setMobileDrawer(!isOpen);
    });
  }

  if (backdrop) {
    backdrop.addEventListener("click", () => setMobileDrawer(false));
  }

  document.addEventListener("keydown", (event) => {
    const drawerOpen = shell.classList.contains("is-mobile-open");
    if (drawerOpen && event.key === "Escape") {
      setMobileDrawer(false);
      return;
    }
    if (!drawerOpen || event.key !== "Tab" || !sidebarEl) {
      return;
    }
    const focusables = Array.from(
      sidebarEl.querySelectorAll(
        'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
      )
    ).filter((node) => !node.disabled);
    if (focusables.length === 0) {
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });

  if (siteSelectEl) {
    siteSelectEl.addEventListener("change", () => {
      const nextId = Number(siteSelectEl.value);
      if (Number.isInteger(nextId) && nextId > 0) {
        actions.selectSite(nextId);
      }
    });
  }

  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => refreshAllData());
  }

  if (severityScopeBtn) {
    severityScopeBtn.addEventListener("click", () => {
      state.overviewSeverityScope =
        state.overviewSeverityScope === "site" ? "fleet" : "site";
      renderOverview(state, actions);
    });
  }

  navButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const viewId = btn.dataset.view;
      if (viewId) {
        activateView(viewId, true);
      }
    });
  });

  const activateViewFromLocation = () => {
    const hashView = window.location.hash.replace(/^#/, "");
    activateView(hashView || "overview", false);
  };
  window.addEventListener("hashchange", activateViewFromLocation);
  window.addEventListener("popstate", activateViewFromLocation);

  const initialHashView = window.location.hash.replace(/^#/, "");
  activateView(initialHashView || "overview", false);
  refreshAllData();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initDashboard);
} else {
  initDashboard();
}
