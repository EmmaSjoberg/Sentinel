import {
  pages,
  pageDescriptions,
  navigationIcons,
  pageSize,
} from "./js/config.js";

import { state, resetFilters } from "./js/state.js";

import { refreshData, postData } from "./js/api.js";

import { getElement, clearNotice, notify } from "./js/utils.js";

import { bindFilterEvents, bindPaginationEvents } from "./js/filters.js";

import { renderOverview } from "./js/pages/overview.js";

import {
  renderAlerts,
  renderInvestigations,
  bindCaseEvents,
} from "./js/pages/cases.js";

import { renderEventExplorer } from "./js/pages/events.js";

import {
  renderDetectionRules,
  getRuleValues,
  bindRuleEvents,
} from "./js/pages/rules.js";

import {
  renderAuditLog,
  renderDataManagement,
  bindDataManagementEvents,
} from "./js/pages/administration.js";

/* API communication */

function submitData(action, body) {
  return postData(action, body, render, notify);
}

/* Navigation */

function navigateTo(page) {
  clearNotice();
  resetFilters();

  state.currentPage = page;
  state.selectedAlertId = null;

  render();

  getElement("heading").focus();
  getElement("nav").classList.remove("open");

  getElement("menu").setAttribute("aria-expanded", "false");
}

function renderNavigation() {
  const groups = [
    ["Monitoring", pages.slice(0, 3)],
    ["Response", pages.slice(3, 5)],
    ["Administration", pages.slice(5)],
  ];

  getElement("nav").innerHTML = groups
    .map(([group, items]) => {
      const buttons = items
        .map((page) => {
          const isActive = page === state.currentPage;

          return `
            <button
              class="${isActive ? "active" : ""}"
              data-page="${page}"
              ${isActive ? 'aria-current="page"' : ""}
            >
              <span
                aria-hidden="true"
                class="nav-icon"
              >
                ${navigationIcons[page]}
              </span>

              ${page}
            </button>
          `;
        })
        .join("");

      return `
        <div class="nav-group">
          <span class="nav-label">${group}</span>
          ${buttons}
        </div>
      `;
    })
    .join("");

  getElement("heading").textContent =
    state.currentPage === "Overview" ? "Security overview" : state.currentPage;

  getElement("subtitle").textContent = pageDescriptions[state.currentPage];
}

/* Page rendering */

const pageRenderers = {
  Overview: renderOverview,
  Alerts: renderAlerts,
  "Event Explorer": renderEventExplorer,
  Investigations: renderInvestigations,
  "Detection Rules": renderDetectionRules,
  "Audit Log": renderAuditLog,
  "Data Management": renderDataManagement,
};

function render() {
  if (!state.data) {
    return;
  }

  renderNavigation();

  getElement("content").innerHTML = pageRenderers[state.currentPage]();

  bindFilterEvents(render);
  bindPaginationEvents(render);
  bindCaseEvents(render, submitData);

  if (state.currentPage === "Detection Rules") {
    bindRuleEvents();
  }

  if (state.currentPage === "Data Management") {
    bindDataManagementEvents(submitData, notify);
  }
}

/* Global event handlers */

document.addEventListener("click", (event) => {
  const button = event.target.closest("button");

  if (!button || button.disabled) {
    return;
  }

  if (button.dataset.number) {
    const pageNumber = Number(button.dataset.number);

    state.offset = (pageNumber - 1) * pageSize;

    render();

    document.querySelector(`[data-number="${pageNumber}"]`)?.focus();

    return;
  }

  if (button.dataset.page) {
    navigateTo(button.dataset.page);
    return;
  }

  if (button.dataset.alert) {
    if (state.currentPage === "Overview") {
      clearNotice();
      resetFilters();

      state.currentPage = "Alerts";
    }

    state.selectedAlertId = button.dataset.alert;

    render();

    getElement("heading").focus();

    return;
  }

  if (button.dataset.rule !== undefined) {
    const index = Number(button.dataset.rule);
    const rule = state.data.rules[index];

    submitData("rule", getRuleValues(rule, index));
  }
});

getElement("menu").onclick = () => {
  const isOpen = getElement("nav").classList.toggle("open");

  getElement("menu").setAttribute("aria-expanded", String(isOpen));
};

/* Application initialization */

refreshData(render).catch((error) => {
  notify(error.message, "error");
});
