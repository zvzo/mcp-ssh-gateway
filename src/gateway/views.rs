//! Public views enriched with live runtime status.

use crate::db::HostRow;
use crate::models::DataSourceRow;

use super::AppState;

// ---------------------------------------------------------------------------
// Host views
// ---------------------------------------------------------------------------

/// Convert a host row into its public view enriched with live runtime status.
pub fn host_view(state: &AppState, row: &HostRow) -> crate::models::HostView {
    let mut view = row.to_view();
    view.runtime = state.manager().runtime(row);
    view
}

pub fn datasource_view(state: &AppState, row: &DataSourceRow) -> crate::models::DataSourceView {
    let runtime = state.db_sources().runtime(row);
    let lan_runtime = state.db_sources().lan_runtime(row);
    row.to_view(runtime, lan_runtime)
}

pub fn list_datasource_views(
    state: &AppState,
) -> Result<Vec<crate::models::DataSourceView>, String> {
    let rows = state
        .db()
        .list_datasources()
        .map_err(|e| format!("读取数据源列表失败：{e}"))?;
    Ok(rows.iter().map(|r| datasource_view(state, r)).collect())
}

pub fn list_host_views(state: &AppState) -> Result<Vec<crate::models::HostView>, String> {
    let rows = state
        .db()
        .list_hosts()
        .map_err(|e| format!("读取主机列表失败：{e}"))?;
    Ok(rows.iter().map(|r| host_view(state, r)).collect())
}
