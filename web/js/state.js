export const state = {
  data: null,
  currentPage: "Overview",
  searchQuery: "",
  statusFilter: "",
  severityFilter: "",
  sourceFilter: "",
  sortOrder: "newest",
  offset: 0,
  selectedAlertId: null,
  noticeTimer: null,
};

export function resetFilters() {
  state.searchQuery = "";
  state.statusFilter = "";
  state.severityFilter = "";
  state.sourceFilter = "";
  state.sortOrder = "newest";
  state.offset = 0;
}
