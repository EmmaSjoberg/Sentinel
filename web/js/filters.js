import { state, resetFilters } from "./state.js";
import { severityLevels, severityRank, pageSize } from "./config.js";
import { getElement, escapeHtml } from "./utils.js";
import { renderOptions } from "./components.js";

/* Filtering and sorting */

function renderStatusFilter(options) {
  if (state.currentPage === "Investigations") {
    return "";
  }

  const isEventExplorer = state.currentPage === "Event Explorer";

  const label = isEventExplorer ? "Result" : "Status";
  const defaultLabel = isEventExplorer ? "All results" : "All statuses";

  return `
    <label>
      ${label}

      <select id="filter">
        ${renderOptions(
          [["", defaultLabel], ...options.map((option) => [option, option])],
          state.statusFilter,
        )}
      </select>
    </label>
  `;
}

function renderSourceFilter() {
  if (state.currentPage !== "Event Explorer") {
    return "";
  }

  const sources = [
    ...new Set(state.data.events.map((event) => event.source)),
  ].sort();

  return `
    <label>
      Source

      <select id="source">
        ${renderOptions(
          [["", "All sources"], ...sources.map((source) => [source, source])],
          state.sourceFilter,
        )}
      </select>
    </label>
  `;
}

function renderSeverityFilter() {
  if (state.currentPage === "Event Explorer") {
    return "";
  }

  return `
    <label>
      Severity

      <select id="severity">
        ${renderOptions(
          [
            ["", "All levels"],
            ...severityLevels.map((level) => [level, level]),
          ],
          state.severityFilter,
        )}
      </select>
    </label>
  `;
}

function renderSortFilter() {
  const options = [
    ["newest", "Newest first"],
    ["oldest", "Oldest first"],
    ["risk", "Highest severity"],
  ].filter(
    ([value]) => state.currentPage !== "Event Explorer" || value !== "risk",
  );

  return `
    <label>
      Sort by

      <select id="sort">
        ${renderOptions(options, state.sortOrder)}
      </select>
    </label>
  `;
}

export function renderToolbar(options) {
  const hasActiveFilters =
    state.searchQuery ||
    state.statusFilter ||
    state.severityFilter ||
    state.sourceFilter ||
    state.sortOrder !== "newest";

  return `
    <div class="toolbar">
      <label>
        Search

        <input
          id="search"
          placeholder="IP, account or keyword"
          value="${escapeHtml(state.searchQuery)}"
        >
      </label>

      ${renderStatusFilter(options)}
      ${renderSourceFilter()}
      ${renderSeverityFilter()}
      ${renderSortFilter()}

      <button
        id="clear"
        class="reset-filter"
        ${hasActiveFilters ? "" : "disabled"}
      >
        ↺ Clear filters
      </button>
    </div>
  `;
}

export function filterRecords(records) {
  const normalizedQuery = state.searchQuery.toLowerCase();

  return records
    .filter((record) => {
      const matchesQuery = JSON.stringify(record)
        .toLowerCase()
        .includes(normalizedQuery);

      const matchesStatus =
        !state.statusFilter || record.status === state.statusFilter;

      const matchesSeverity =
        !state.severityFilter || record.severity === state.severityFilter;

      const matchesSource =
        !state.sourceFilter || record.source === state.sourceFilter;

      return matchesQuery && matchesStatus && matchesSeverity && matchesSource;
    })
    .sort((first, second) => {
      if (state.sortOrder === "risk") {
        return (
          severityRank[second.severity] - severityRank[first.severity] ||
          second.timestamp.localeCompare(first.timestamp)
        );
      }

      if (state.sortOrder === "oldest") {
        return first.timestamp.localeCompare(second.timestamp);
      }

      return second.timestamp.localeCompare(first.timestamp);
    });
}

/* Pagination */

export function renderPagination(records, renderRecords) {
  const totalPages = Math.max(1, Math.ceil(records.length / pageSize));

  state.offset = Math.min(state.offset, (totalPages - 1) * pageSize);

  const current = state.offset / pageSize + 1;

  const pageNumbers = [
    ...new Set(
      [1, current - 1, current, current + 1, totalPages].filter(
        (number) => number >= 1 && number <= totalPages,
      ),
    ),
  ].sort((first, second) => first - second);

  const buttons = pageNumbers
    .map((number, index) => {
      const showEllipsis = index > 0 && number - pageNumbers[index - 1] > 1;

      return `
        ${showEllipsis ? "<span>…</span>" : ""}

        <button
          data-number="${number}"
          ${number === current ? 'aria-current="page"' : ""}
          aria-label="Page ${number}"
        >
          ${number}
        </button>
      `;
    })
    .join("");

  const firstRecord = records.length ? state.offset + 1 : 0;

  const lastRecord = Math.min(state.offset + pageSize, records.length);

  const visibleRecords = records.slice(state.offset, state.offset + pageSize);

  return `
    ${renderRecords(visibleRecords)}

    <div class="toolbar pagination">
      <span aria-live="polite">
        Showing ${firstRecord}–${lastRecord}
        of ${records.length}
      </span>

      <button
        id="prev"
        ${state.offset === 0 ? "disabled" : ""}
      >
        Previous
      </button>

      ${buttons}

      <button
        id="next"
        ${state.offset + pageSize >= records.length ? "disabled" : ""}
      >
        Next
      </button>
    </div>
  `;
}

/* Filter event handlers */

export function bindFilterEvents(render) {
  const searchInput = getElement("search");

  if (searchInput) {
    searchInput.oninput = (event) => {
      state.searchQuery = event.target.value;
      state.offset = 0;

      const cursorPosition = event.target.selectionStart;

      render();

      const updatedInput = getElement("search");

      updatedInput.focus();
      updatedInput.setSelectionRange(cursorPosition, cursorPosition);
    };
  }

  const filters = [
    [
      "filter",
      (value) => {
        state.statusFilter = value;
      },
    ],
    [
      "source",
      (value) => {
        state.sourceFilter = value;
      },
    ],
    [
      "severity",
      (value) => {
        state.severityFilter = value;
      },
    ],
    [
      "sort",
      (value) => {
        state.sortOrder = value;
      },
    ],
  ];

  for (const [id, updateFilter] of filters) {
    const element = getElement(id);

    if (!element) {
      continue;
    }

    element.onchange = (event) => {
      updateFilter(event.target.value);

      state.offset = 0;
      render();

      getElement(id)?.focus();
    };
  }

  const clearButton = getElement("clear");

  if (clearButton) {
    clearButton.onclick = () => {
      resetFilters();
      render();

      getElement("search").focus();
    };
  }
}

/* Pagination event handlers */

export function bindPaginationEvents(render) {
  const previousButton = getElement("prev");
  const nextButton = getElement("next");

  if (previousButton) {
    previousButton.onclick = () => {
      state.offset = Math.max(0, state.offset - pageSize);

      render();
    };
  }

  if (nextButton) {
    nextButton.onclick = () => {
      state.offset += pageSize;
      render();
    };
  }
}
