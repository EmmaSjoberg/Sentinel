import { state } from "../state.js";

import { renderPanel, renderEventTable } from "../components.js";

import { renderToolbar, renderPagination, filterRecords } from "../filters.js";

export function renderEventExplorer() {
  return renderPanel(
    "Authentication events",
    renderToolbar(["SUCCESS", "FAILURE"]) +
      renderPagination(filterRecords(state.data.events), renderEventTable),
  );
}
