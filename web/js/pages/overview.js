import { state } from "../state.js";
import { severityLevels } from "../config.js";
import { escapeHtml } from "../utils.js";
import { renderPanel, renderAlertTable } from "../components.js";

/* Dashboard metrics */

function renderMetrics(activeAlerts) {
  const metrics = [
    ["Total events", state.data.summary.total],
    ["Failed logins", state.data.summary.failure],
    ["Active alerts", activeAlerts.length],
    [
      "Open investigations",
      state.data.alerts.filter((alert) => alert.status === "Investigating")
        .length,
    ],
  ];

  return `
    <div class="cards">
      ${metrics
        .map(
          ([label, value]) => `
            <div class="metric">
              <span>${label}</span>
              <strong>${value}</strong>
            </div>
          `,
        )
        .join("")}
    </div>
  `;
}

/* Authentication activity */

function getDailyTimeline() {
  const days = {};

  for (const entry of state.data.summary.timeline) {
    const day = entry.hour.slice(0, 10);

    days[day] ??= {
      hour: day,
      success: 0,
      failure: 0,
    };

    days[day].success += entry.success;
    days[day].failure += entry.failure;
  }

  return Object.values(days);
}

function renderAuthenticationChart() {
  const timeline = getDailyTimeline();

  const maximum = Math.max(
    1,
    ...timeline.map((entry) => entry.success + entry.failure),
  );

  const axis = [maximum, Math.round(maximum / 2), 0]
    .map((value) => `<span>${value}</span>`)
    .join("");

  const bars = timeline
    .map((entry) => {
      const successHeight = (entry.success / maximum) * 100;
      const failureHeight = (entry.failure / maximum) * 100;

      const description = escapeHtml(
        `${entry.hour}: ${entry.success} successful, ` +
          `${entry.failure} failed`,
      );

      return `
        <div
          class="bar"
          tabindex="0"
          aria-label="${description}"
          title="${description}"
        >
          <i style="height:${successHeight}%"></i>
          <b style="height:${failureHeight}%"></b>
        </div>
      `;
    })
    .join("");

  const dates = [
    timeline[0],
    timeline[Math.floor(timeline.length / 2)],
    timeline.at(-1),
  ]
    .filter(Boolean)
    .map(
      (entry) => `
        <span>
          ${escapeHtml(entry.hour.slice(5))}
        </span>
      `,
    )
    .join("");

  return renderPanel(
    "Authentication activity",
    `
      <p>Blue: success · Red: failure · Daily UTC</p>

      <div class="chart-layout">
        <div class="chart-axis">
          ${axis}
        </div>

        <div class="chart">
          ${bars}
        </div>
      </div>

      <div class="chart-dates">
        ${dates}
      </div>
    `,
  );
}

/* Alert severity */

function renderSeverityChart(activeAlerts) {
  const rows = severityLevels
    .map((level) => {
      const count = activeAlerts.filter(
        (alert) => alert.severity === level,
      ).length;

      const percentage = (count / Math.max(1, activeAlerts.length)) * 100;

      return `
        <div class="severity-row ${level}">
          <span>${level}</span>

          <div class="track">
            <span style="width:${percentage}%"></span>
          </div>

          <strong>${count}</strong>
        </div>
      `;
    })
    .join("");

  return renderPanel("Active alert severity", rows);
}

/* Page rendering */

export function renderOverview() {
  const activeAlerts = state.data.alerts.filter(
    (alert) => alert.status === "New" || alert.status === "Investigating",
  );

  const recentAlerts = renderPanel(
    "Recent alerts",
    `
      ${renderAlertTable(state.data.alerts.slice(0, 5))}

      <div class="actions">
        <button data-page="Alerts">
          View all alerts
        </button>
      </div>
    `,
  );

  return `
    ${renderMetrics(activeAlerts)}

    <div class="split">
      ${renderAuthenticationChart()}
      ${renderSeverityChart(activeAlerts)}
    </div>

    ${recentAlerts}
  `;
}
