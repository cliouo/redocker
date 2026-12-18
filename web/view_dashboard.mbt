///|
/// Tab 1: Overview metrics, per-user quota usage bars, and recent pull events.

///|
fn view_quota_meter(used : Int64, quota : Int64?) -> @html.Html {
  let pct = quota_percent(used, quota)
  let level = quota_level_class(used, quota)
  let pct_label = match quota {
    Some(q) if q > 0L => "\{pct}%"
    _ => "无上限"
  }
  @html.div(class="quota-cell", [
    @html.div(class="quota-numbers", [
      @html.span(class="mono-num", format_bytes(used)),
      @html.span(class="quota-sep", "/"),
      @html.span(class="mono-num text-muted", format_quota(quota)),
      @html.span(class="quota-pct mono-num", pct_label),
    ]),
    @html.div(class="meter-track", [
      @html.div(
        class="meter-fill \{level}",
        style=["width:\{pct}%"],
        @html.nothing,
      ),
    ]),
  ])
}

///|
fn count_events_by_outcome(events : Array[PullEvent], outcome : String) -> Int32 {
  if outcome == "all" {
    return events.length()
  }
  let mut count = 0
  for ev in events {
    if ev.outcome == outcome {
      count += 1
    }
  }
  count
}

///|
pub fn view_dashboard(model : Model, emit : @cmd.Emit[Msg]) -> @html.Html {
  let filtered_events : Array[PullEvent] = []
  for ev in model.events {
    if model.event_filter == "all" || ev.outcome == model.event_filter {
      filtered_events.push(ev)
    }
  }

  let user_rows : Array[@html.Html] = []
  for row in model.overview.users {
    user_rows.push(
      @html.tr([
        @html.th(scope=Row, class="cell-primary", row.username),
        @html.td(
          @html.div(
            class="cell-badges",
            [
              @html.span(
                class=if row.role == "admin" {
                  "pill pill-admin"
                } else {
                  "pill pill-neutral"
                },
                role_label(row.role),
              ),
              @html.span(
                class=if row.enabled { "pill pill-ok" } else { "pill pill-danger" },
                if row.enabled { "正常" } else { "已禁用" },
              ),
            ],
          ),
        ),
        @html.td(view_quota_meter(row.month_used_bytes, row.monthly_quota_bytes)),
        @html.td(view_quota_meter(row.total_used_bytes, row.total_quota_bytes)),
      ]),
    )
  }

  let event_rows : Array[@html.Html] = []
  for ev in filtered_events {
    let image_ref = if ev.registry.is_empty() {
      ev.repo
    } else if ev.repo.is_empty() {
      ev.registry
    } else {
      "\{ev.registry}/\{ev.repo}"
    }
    let actor = if ev.key_name.is_empty() {
      ev.username
    } else if ev.username.is_empty() {
      ev.key_name
    } else {
      "\{ev.username} · \{ev.key_name}"
    }
    let status_cls = if ev.status_code >= 200 && ev.status_code < 300 {
      "mono-num status-ok"
    } else if ev.status_code >= 400 {
      "mono-num status-err"
    } else {
      "mono-num text-muted"
    }
    event_rows.push(
      @html.tr([
        @html.th(
          scope=Row,
          class="cell-primary mono-num",
          format_timestamp_short(ev.created_at),
        ),
        @html.td(if actor.is_empty() { "-" } else { actor }),
        @html.td(class="cell-mono cell-repo", title=image_ref, image_ref),
        @html.td(
          if ev.kind.is_empty() {
            @html.text("-")
          } else {
            @html.span(class=key_kind_badge_class(ev.kind), key_kind_short_label(ev.kind))
          },
        ),
        @html.td(class="mono-num", format_bytes(ev.bytes)),
        @html.td(class=status_cls, ev.status_code.to_string()),
        @html.td(
          @html.span(
            class=outcome_badge_class(ev.outcome),
            outcome_label(ev.outcome),
          ),
        ),
        @html.td(class="mono-num text-muted", format_duration_ms(ev.duration_ms)),
        @html.td(
          class="mono-num text-muted",
          if ev.client_ip.is_empty() { "-" } else { ev.client_ip },
        ),
      ]),
    )
  }

  fn filter_chip(code : String, label : String) -> @html.Html {
    let active = model.event_filter == code
    let count = count_events_by_outcome(model.events, code)
    @html.button(
      type_="button",
      class=if active { "chip chip-active" } else { "chip" },
      on_click=emit(SetEventFilter(code)),
      attrs=@html.Attrs::build().aria_pressed(if active { "true" } else { "false" }),
      [
        @html.span(label),
        @html.span(class="chip-count mono-num", count.to_string()),
      ],
    )
  }

  @html.div(class="page-stack", [
    @html.div(class="page-header", [
      @html.div([
        @html.h1(class="page-title", "总览与流水"),
        @html.p(
          class="page-subtitle",
          "实时流量统计、成员配额进度与最近 50 条拉取事件记录",
        ),
      ]),
      @html.div(class="page-header-actions", [
        @html.button(
          type_="button",
          class="btn btn-secondary",
          disabled=model.loading_dashboard,
          on_click=emit(RefreshActiveTab),
          if model.loading_dashboard { "同步中…" } else { "刷新数据" },
        ),
      ]),
    ]),
    if !model.dashboard_error.is_empty() {
      @html.div(
        class="alert alert-danger",
        attrs=@html.Attrs::build().role("alert"),
        model.dashboard_error,
      )
    } else {
      @html.nothing
    },
    // KPI metrics strip
    @html.section(
      class="kpi-strip",
      attrs=@html.Attrs::build().aria_label("流量总览指标"),
      [
        @html.div(class="kpi-cell", [
          @html.span(class="kpi-label", "今日流量"),
          @html.strong(
            class="kpi-value mono-num",
            format_bytes(model.overview.today_bytes),
          ),
          @html.span(class="kpi-note", "UTC 当日累计出站字节"),
        ]),
        @html.div(class="kpi-cell", [
          @html.span(class="kpi-label", "本月流量"),
          @html.strong(
            class="kpi-value mono-num",
            format_bytes(model.overview.month_bytes),
          ),
          @html.span(class="kpi-note", "当前计费自然月已消耗"),
        ]),
        @html.div(class="kpi-cell", [
          @html.span(class="kpi-label", "累计总流量"),
          @html.strong(
            class="kpi-value mono-num",
            format_bytes(model.overview.total_bytes),
          ),
          @html.span(
            class="kpi-note",
            "覆盖 \{model.overview.users.length()} 个账号",
          ),
        ]),
      ],
    ),
    // Per-user usage table
    @html.section(class="panel", [
      @html.div(class="panel-header", [
        @html.div([
          @html.h2(id="usage-table-heading", class="panel-title", "用户配额与用量"),
          @html.p(
            class="panel-desc",
            "接近 80% 显示琥珀色提醒，超过 95% 显示红色超限预警",
          ),
        ]),
      ]),
      if user_rows.is_empty() {
        @html.div(
          class="empty-state",
          if model.loading_dashboard { "正在加载用量数据…" } else { "暂无用户用量记录" },
        )
      } else {
        @html.div(
          class="table-wrapper",
          attrs=@html.Attrs::build()
            .tabindex(0)
            .role("region")
            .aria_labelledby("usage-table-heading"),
          [
            @html.table(
              class="data-table",
              style=[
                "--label-2:'角色与状态'",
                "--label-3:'本月用量 / 月配额'",
                "--label-4:'总用量 / 总配额'",
              ],
              [
                @html.thead([
                  @html.tr([
                    @html.th(scope=Col, "用户"),
                    @html.th(scope=Col, "角色与状态"),
                    @html.th(scope=Col, "本月用量 / 月配额"),
                    @html.th(scope=Col, "总用量 / 总配额"),
                  ]),
                ]),
                @html.tbody(user_rows),
              ],
            ),
          ],
        )
      },
    ]),
    // Recent pull events
    @html.section(class="panel", [
      @html.div(class="panel-header panel-header-wrap", [
        @html.div([
          @html.h2(id="events-table-heading", class="panel-title", "最近拉取流水"),
          @html.p(
            class="panel-desc",
            "按时间倒序展示最近 50 次镜像层与清单拉取记录",
          ),
        ]),
        @html.div(class="chip-group", [
          filter_chip("all", "全部"),
          filter_chip("ok", "成功 ok"),
          filter_chip("not_found", "未命中 404"),
          filter_chip("client_abort", "客户端中止"),
          filter_chip("quota_exceeded", "配额超限"),
          filter_chip("upstream_error", "上游错误"),
        ]),
      ]),
      if event_rows.is_empty() {
        @html.div(
          class="empty-state",
          if model.loading_dashboard {
            "正在加载拉取流水…"
          } else if model.event_filter != "all" {
            "当前筛选条件下暂无拉取流水"
          } else {
            "暂无拉取流水记录，执行一次 docker pull 后将实时显示于此"
          },
        )
      } else {
        @html.div(
          class="table-wrapper",
          attrs=@html.Attrs::build()
            .tabindex(0)
            .role("region")
            .aria_labelledby("events-table-heading"),
          [
            @html.table(
              class="data-table data-table-events",
              style=[
                "--label-2:'用户 / 凭证'",
                "--label-3:'镜像仓库'",
                "--label-4:'类型'",
                "--label-5:'流量'",
                "--label-6:'状态码'",
                "--label-7:'结果'",
                "--label-8:'耗时'",
                "--label-9:'客户端 IP'",
              ],
              [
                @html.thead([
                  @html.tr([
                    @html.th(scope=Col, "时间"),
                    @html.th(scope=Col, "用户 / 凭证"),
                    @html.th(scope=Col, "镜像仓库"),
                    @html.th(scope=Col, "类型"),
                    @html.th(scope=Col, "流量"),
                    @html.th(scope=Col, "状态码"),
                    @html.th(scope=Col, "结果"),
                    @html.th(scope=Col, "耗时"),
                    @html.th(scope=Col, "客户端 IP"),
                  ]),
                ]),
                @html.tbody(event_rows),
              ],
            ),
          ],
        )
      },
    ]),
  ])
}
