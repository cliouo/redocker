///|
/// Tab 4: Admin Center (visible ONLY when role == "admin"):
/// - Single-repository Private Share Wizard (`kind: "share"`)
/// - User creation, quota/enabled editing, and soft-revocation
/// - System settings (`extra_registries`, `base_domain`, fallback status)
/// - Change own password form (shared with header password modal)

///|
pub fn view_password_change_form(
  form : PasswordChangeForm,
  id_prefix : String,
  emit : @cmd.Emit[Msg],
  show_cancel~ : Bool = false,
) -> @html.Html {
  @html.form(
    class="form-stack",
    on_submit=emit(SubmitChangePassword),
    [
      if !form.error.is_empty() {
        @html.div(
          class="alert alert-danger",
          attrs=@html.Attrs::build().role("alert"),
          form.error,
        )
      } else {
        @html.nothing
      },
      if !form.success.is_empty() {
        @html.div(
          class="alert alert-ok",
          attrs=@html.Attrs::build().role("status"),
          form.success,
        )
      } else {
        @html.nothing
      },
      @html.div(class="field", [
        @html.label(
          for_="\{id_prefix}-current-pw",
          class="field-label",
          "当前密码",
        ),
        @html.input(
          id="\{id_prefix}-current-pw",
          name="current_password",
          input_type=Password,
          class="input",
          value=form.current_password,
          auto_complete="current-password",
          required=true,
          on_input=emit.map(v => SetCurrentPasswordInput(v)),
        ),
      ]),
      @html.div(class="field", [
        @html.label(
          for_="\{id_prefix}-new-pw",
          class="field-label",
          "新密码（至少 6 位）",
        ),
        @html.input(
          id="\{id_prefix}-new-pw",
          name="new_password",
          input_type=Password,
          class="input",
          value=form.new_password,
          auto_complete="new-password",
          required=true,
          on_input=emit.map(v => SetNewPasswordInput(v)),
        ),
      ]),
      @html.div(class="field", [
        @html.label(
          for_="\{id_prefix}-confirm-pw",
          class="field-label",
          "确认新密码",
        ),
        @html.input(
          id="\{id_prefix}-confirm-pw",
          name="confirm_password",
          input_type=Password,
          class="input",
          value=form.confirm_password,
          auto_complete="new-password",
          required=true,
          on_input=emit.map(v => SetConfirmPasswordInput(v)),
        ),
      ]),
      @html.div(class="form-actions", [
        if show_cancel {
          @html.button(
            type_="button",
            class="btn btn-secondary",
            on_click=emit(DismissPasswordModal),
            "取消",
          )
        } else {
          @html.nothing
        },
        @html.button(
          type_="submit",
          class="btn btn-primary",
          disabled=form.submitting,
          if form.submitting { "正在更新…" } else { "更新密码" },
        ),
      ]),
    ],
  )
}

///|
fn view_member_grants_panel(
  model : Model,
  base_domain : String,
  emit : @cmd.Emit[Msg],
) -> @html.Html {
  let gf = model.grant_form
  let domain_preview = if base_domain.is_empty() {
    "mirror.example.com"
  } else {
    base_domain
  }
  let grant_reg_preview = if gf.registry.trim().is_empty() {
    "ghcr.io"
  } else {
    gf.registry.trim().to_owned()
  }
  let grant_scope_preview = if gf.repo_scope.trim().is_empty() {
    "gameomen/gameomen-server"
  } else {
    gf.repo_scope.trim().to_owned()
  }
  let shareable_creds = admin_shareable_creds(model)
  let cred_options : Array[@html.Html] = []
  if shareable_creds.is_empty() {
    cred_options.push(
      @html.option(value="", selected=true, "暂无可用 GHCR PAT，请先添加"),
    )
  } else {
    for c in shareable_creds {
      let id_s = c.id.to_string()
      let scope_s = if c.repo_prefix.is_empty() { "*" } else { c.repo_prefix }
      cred_options.push(
        @html.option(
          value=id_s,
          selected=gf.cred_id_str == id_s,
          "\{c.name} (\{c.upstream_username} · \{c.registry}/\{scope_s})",
        ),
      )
    }
  }
  let user_options : Array[@html.Html] = []
  if model.users.is_empty() {
    user_options.push(@html.option(value="", selected=true, "暂无可用成员"))
  } else {
    for u in model.users {
      let id_s = u.id.to_string()
      let status_s = if u.enabled { "" } else { " [已禁用]" }
      user_options.push(
        @html.option(
          value=id_s,
          selected=gf.grantee_user_id_str == id_s,
          "\{u.username} (\{role_label(u.role)})\{status_s}",
        ),
      )
    }
  }
  let grant_rows : Array[@html.Html] = []
  for g in model.grants {
    let busy = model.grant_action_busy_id == Some(g.id)
    let exp_text = match g.expires_at {
      Some(ts) => format_timestamp_short(ts)
      None => "永久有效"
    }
    grant_rows.push(
      @html.tr([
        @html.th(scope=Row, class="cell-primary", g.grantee_username),
        @html.td(
          @html.code(class="mono-text", "\{g.registry}/\{g.repo_scope}"),
        ),
        @html.td(
          if g.cred_name.is_empty() {
            "#\{g.upstream_cred_id}"
          } else {
            g.cred_name
          },
        ),
        @html.td(class="mono-num", exp_text),
        @html.td(
          @html.span(
            class=if g.enabled { "pill pill-ok" } else { "pill pill-danger" },
            if g.enabled { "生效中" } else { "已暂停" },
          ),
        ),
        @html.td(
          @html.div(class="cell-actions", [
            @html.button(
              type_="button",
              class="btn btn-secondary btn-sm",
              disabled=busy,
              on_click=emit(ToggleGrantEnabled(g)),
              if g.enabled { "暂停" } else { "恢复" },
            ),
            @html.button(
              type_="button",
              class="btn btn-danger-ghost btn-sm",
              disabled=busy,
              on_click=emit(DeleteGrant(g.id)),
              "撤销",
            ),
          ]),
        ),
      ]),
    )
  }

  @html.section(class="panel panel-accent", [
    @html.div(class="panel-header panel-header-wrap", [
      @html.div([
        @html.div(class="panel-title-row", [
          @html.h2(class="panel-title", "成员私仓授权（免配 PAT）"),
          @html.span(class="pill pill-ok", "推荐 · 支持 org/*"),
        ]),
        @html.p(
          class="panel-desc",
          "把管理员的 GHCR PAT 按组织（如 gameomen/*）或仓库白名单直接授权给成员，成员无需配置 PAT，用自己的个人 docker login 即可同时拉取公开镜像与授权私仓",
        ),
      ]),
    ]),
    @html.form(
      class="form-stack",
      on_submit=emit(SubmitCreateGrant),
      [
        @html.div(class="form-grid-2", [
          @html.div(class="field", [
            @html.label(
              for_="grant-cred",
              class="field-label",
              "1. 选择管理员 GHCR PAT",
            ),
            @html.select(
              id="grant-cred",
              name="grant_cred_id",
              class="input",
              disabled=shareable_creds.is_empty(),
              on_change=emit.map(v => SetGrantCredId(v)),
              cred_options,
            ),
          ]),
          @html.div(class="field", [
            @html.label(for_="grant-user", class="field-label", "2. 授权给成员"),
            @html.select(
              id="grant-user",
              name="grant_user_id",
              class="input",
              disabled=model.users.is_empty(),
              on_change=emit.map(v => SetGrantGranteeUserId(v)),
              user_options,
            ),
          ]),
        ]),
        @html.div(class="form-grid-2", [
          @html.div(class="field", [
            @html.label(
              for_="grant-registry",
              class="field-label",
              "3. 镜像仓库域名",
            ),
            @html.input(
              id="grant-registry",
              name="grant_registry",
              input_type=Text,
              class="input mono-text",
              value=gf.registry,
              placeholder="ghcr.io",
              required=true,
              on_input=emit.map(v => SetGrantRegistry(v)),
              attrs=@html.Attrs::build().spellcheck(false).autocapitalize("none"),
            ),
          ]),
          @html.div(class="field", [
            @html.label(
              for_="grant-scope",
              class="field-label",
              "授权范围（org/* 或逗号分隔多仓库）",
            ),
            @html.input(
              id="grant-scope",
              name="grant_repo_scope",
              input_type=Text,
              class="input mono-text",
              value=gf.repo_scope,
              placeholder="例如：gameomen/* 或 gameomen/server,gameomen/agent",
              required=true,
              on_input=emit.map(v => SetGrantRepoScope(v)),
              attrs=@html.Attrs::build().spellcheck(false).autocapitalize("none"),
            ),
          ]),
        ]),
        @html.div(class="field", [
          @html.span(class="field-label", "4. 授权有效期（默认永久，随时可一键撤销）"),
          view_ttl_presets(gf.ttl_preset, p => emit(SetGrantTtl(p))),
        ]),
        @html.div(class="share-preview-strip", [
          @html.span(class="share-preview-label", "成员拉取示例"),
          @html.code(
            class="mono-text",
            "docker pull \{domain_preview}/\{grant_reg_preview}/\{grant_scope_preview}:latest",
          ),
        ]),
        if !gf.error.is_empty() {
          @html.div(
            class="alert alert-danger",
            attrs=@html.Attrs::build().role("alert"),
            gf.error,
          )
        } else {
          @html.nothing
        },
        @html.div(class="form-actions", [
          @html.button(
            type_="submit",
            class="btn btn-primary",
            disabled=gf.submitting || shareable_creds.is_empty(),
            if gf.submitting { "正在授权…" } else { "授予成员私仓权限" },
          ),
        ]),
      ],
    ),
    if !grant_rows.is_empty() {
      @html.div(class="table-wrap", [
        @html.table(class="data-table", [
          @html.thead(
            @html.tr([
              @html.th(scope=Col, "成员"),
              @html.th(scope=Col, "授权范围"),
              @html.th(scope=Col, "绑定 PAT"),
              @html.th(scope=Col, "有效期"),
              @html.th(scope=Col, "状态"),
              @html.th(scope=Col, "操作"),
            ]),
          ),
          @html.tbody(grant_rows),
        ]),
      ])
    } else {
      @html.nothing
    },
  ])
}

///|
fn view_share_wizard(
  model : Model,
  base_domain : String,
  emit : @cmd.Emit[Msg],
) -> @html.Html {
  let sf = model.share_form
  let domain_preview = if base_domain.is_empty() {
    "mirror.example.com"
  } else {
    base_domain
  }
  let shareable_creds = admin_shareable_creds(model)
  let cred_options : Array[@html.Html] = []
  if shareable_creds.is_empty() {
    cred_options.push(
      @html.option(value="", selected=true, "暂无可用 GHCR PAT，请先添加"),
    )
  } else {
    for c in shareable_creds {
      let id_s = c.id.to_string()
      let scope_s = if c.repo_prefix.is_empty() { "*" } else { c.repo_prefix }
      cred_options.push(
        @html.option(
          value=id_s,
          selected=sf.cred_id_str == id_s,
          "\{c.name} (\{c.upstream_username} · \{c.registry}/\{scope_s})",
        ),
      )
    }
  }

  let user_options : Array[@html.Html] = []
  if model.users.is_empty() {
    user_options.push(@html.option(value="", selected=true, "暂无可用成员"))
  } else {
    for u in model.users {
      let id_s = u.id.to_string()
      let status_s = if u.enabled { "" } else { " [已禁用]" }
      user_options.push(
        @html.option(
          value=id_s,
          selected=sf.recipient_user_id_str == id_s,
          "\{u.username} (\{role_label(u.role)})\{status_s}",
        ),
      )
    }
  }

  let repo_preview = if sf.share_repository.trim().is_empty() {
    "my-org/private-app"
  } else {
    sf.share_repository.trim().to_owned()
  }
  let reg_preview = if sf.share_registry.trim().is_empty() {
    "ghcr.io"
  } else {
    sf.share_registry.trim().to_owned()
  }

  @html.section(class="panel panel-accent", [
    @html.div(class="panel-header panel-header-wrap", [
      @html.div([
        @html.div(class="panel-title-row", [
          @html.h2(class="panel-title", "独立受限私仓分享向导"),
          @html.span(class="pill pill-share", "kind: share"),
        ]),
        @html.p(
          class="panel-desc",
          "签发独立临时 docker login 凭证并严格锁定到指定组织（org/*）或仓库白名单，适合临时外部机器使用，绝不暴露原始 PAT",
        ),
      ]),
      if shareable_creds.is_empty() {
        @html.button(
          type_="button",
          class="btn btn-secondary btn-sm",
          on_click=emit(SelectTab(TabCreds)),
          "去添加 GHCR PAT",
        )
      } else {
        @html.nothing
      },
    ]),
    @html.form(
      class="form-stack",
      on_submit=emit(SubmitShareWizard),
      [
        @html.div(class="form-grid-2", [
          @html.div(class="field", [
            @html.label(
              for_="share-cred",
              class="field-label",
              "1. 绑定管理员 GHCR PAT",
            ),
            @html.select(
              id="share-cred",
              name="bound_upstream_cred_id",
              class="input",
              disabled=shareable_creds.is_empty(),
              on_change=emit.map(v => SetShareCredId(v)),
              cred_options,
            ),
          ]),
          @html.div(class="field", [
            @html.label(for_="share-user", class="field-label", "2. 接收成员"),
            @html.select(
              id="share-user",
              name="recipient_user_id",
              class="input",
              disabled=model.users.is_empty(),
              on_change=emit.map(v => SetShareRecipientUserId(v)),
              user_options,
            ),
          ]),
        ]),
        @html.div(class="form-grid-3", [
          @html.div(class="field", [
            @html.label(
              for_="share-registry",
              class="field-label",
              "3. 镜像仓库域名",
            ),
            @html.input(
              id="share-registry",
              name="share_registry",
              input_type=Text,
              class="input mono-text",
              value=sf.share_registry,
              placeholder="ghcr.io",
              required=true,
              on_input=emit.map(v => SetShareRegistry(v)),
              attrs=@html.Attrs::build().spellcheck(false).autocapitalize("none"),
            ),
          ]),
          @html.div(class="field", [
            @html.label(
              for_="share-repo",
              class="field-label",
              "授权仓库范围（org/* 或逗号多仓库）",
            ),
            @html.input(
              id="share-repo",
              name="share_repository",
              input_type=Text,
              class="input mono-text",
              value=sf.share_repository,
              placeholder="例如：gameomen/* 或 gameomen/server,gameomen/agent",
              required=true,
              on_input=emit.map(v => SetShareRepository(v)),
              attrs=@html.Attrs::build().spellcheck(false).autocapitalize("none"),
            ),
          ]),
          @html.div(class="field", [
            @html.label(for_="share-name", class="field-label", "凭证备注名称（可选）"),
            @html.input(
              id="share-name",
              name="share_name",
              input_type=Text,
              class="input",
              value=sf.name,
              placeholder="默认自动生成",
              on_input=emit.map(v => SetShareName(v)),
            ),
          ]),
        ]),
        @html.div(class="form-grid-2", [
          @html.div(class="field", [
            @html.span(class="field-label", "4. 分享有效期"),
            view_ttl_presets(sf.ttl_preset, p => emit(SetShareTtl(p))),
          ]),
          @html.div(class="field", [
            @html.span(class="field-label", "单次分享流量配额"),
            view_quota_presets(
              sf.quota_preset,
              sf.custom_quota_gib,
              "share-custom-quota",
              q => emit(SetShareQuota(q)),
              emit.map(v => SetShareCustomQuota(v)),
            ),
          ]),
        ]),
        @html.div(class="share-preview-strip", [
          @html.span(class="share-preview-label", "目标拉取路径预览"),
          @html.code(
            class="mono-text",
            "docker pull \{domain_preview}/\{reg_preview}/\{repo_preview}:latest",
          ),
        ]),
        if !sf.error.is_empty() {
          @html.div(
            class="alert alert-danger",
            attrs=@html.Attrs::build().role("alert"),
            sf.error,
          )
        } else {
          @html.nothing
        },
        @html.div(class="form-actions", [
          @html.button(
            type_="submit",
            class="btn btn-primary",
            disabled=sf.submitting || shareable_creds.is_empty(),
            if sf.submitting { "正在签发分享凭证…" } else { "签发受限分享凭证" },
          ),
        ]),
      ],
    ),
  ])
}

///|
fn view_users_panel(model : Model, emit : @cmd.Emit[Msg]) -> @html.Html {
  let uf = model.user_form
  let current_uid = match model.session {
    Some(s) => s.user.id
    None => -1L
  }

  let rows : Array[@html.Html] = []
  for u in model.users {
    let is_self = u.id == current_uid
    rows.push(
      @html.tr([
        @html.th(scope=Row, class="cell-primary", [
          @html.span(u.username),
          if is_self {
            @html.span(class="pill pill-info pill-inline", "当前")
          } else {
            @html.nothing
          },
        ]),
        @html.td(
          @html.span(
            class=if u.role == "admin" { "pill pill-admin" } else { "pill pill-neutral" },
            role_label(u.role),
          ),
        ),
        @html.td(
          @html.span(
            class=if u.enabled { "pill pill-ok" } else { "pill pill-danger" },
            if u.enabled { "启用" } else { "已禁用" },
          ),
        ),
        @html.td(class="mono-num", format_quota(u.monthly_quota_bytes)),
        @html.td(class="mono-num", format_quota(u.total_quota_bytes)),
        @html.td(
          @html.div(
            class="cell-actions",
            [
              @html.button(
                type_="button",
                class="btn btn-ghost btn-sm",
                on_click=emit(StartEditUser(u)),
                "编辑",
              ),
              @html.button(
                type_="button",
                class="btn btn-ghost btn-sm",
                disabled=is_self,
                on_click=emit(ToggleUserEnabledQuick(u)),
                if u.enabled { "禁用" } else { "启用" },
              ),
              @html.button(
                type_="button",
                class="btn btn-danger-ghost btn-sm",
                disabled=is_self,
                on_click=emit(RequestDeleteUser(u)),
                "软注销",
              ),
            ],
          ),
        ),
      ]),
    )
  }

  let edit_drawer = match model.editing_user {
    None => @html.nothing
    Some(eu) =>
      @html.form(
        class="edit-user-box form-stack",
        on_submit=emit(SubmitEditUser),
        [
          @html.div(class="edit-user-header", [
            @html.strong("编辑成员配置：\{eu.username}"),
            @html.button(
              type_="button",
              class="btn btn-ghost btn-sm",
              on_click=emit(CancelEditUser),
              "取消编辑",
            ),
          ]),
          @html.div(class="form-grid-4", [
            @html.div(class="field", [
              @html.label(for_="edit-user-enabled", class="field-label", "账号状态"),
              @html.select(
                id="edit-user-enabled",
                class="input",
                on_change=emit.map(v => SetEditUserEnabled(v == "true")),
                [
                  @html.option(value="true", selected=eu.enabled, "启用"),
                  @html.option(value="false", selected=!eu.enabled, "禁用"),
                ],
              ),
            ]),
            @html.div(class="field", [
              @html.label(
                for_="edit-user-mq",
                class="field-label",
                "月配额 (GiB，留空不限)",
              ),
              @html.input(
                id="edit-user-mq",
                input_type=Text,
                class="input",
                value=eu.monthly_quota_gib,
                placeholder="不限",
                inputmode="decimal",
                on_input=emit.map(v => SetEditUserMonthlyQuota(v)),
              ),
            ]),
            @html.div(class="field", [
              @html.label(
                for_="edit-user-tq",
                class="field-label",
                "总配额 (GiB，留空不限)",
              ),
              @html.input(
                id="edit-user-tq",
                input_type=Text,
                class="input",
                value=eu.total_quota_gib,
                placeholder="不限",
                inputmode="decimal",
                on_input=emit.map(v => SetEditUserTotalQuota(v)),
              ),
            ]),
            @html.div(class="field", [
              @html.label(
                for_="edit-user-pw",
                class="field-label",
                "重置密码（可选）",
              ),
              @html.input(
                id="edit-user-pw",
                input_type=Password,
                class="input",
                value=eu.new_password,
                placeholder="留空则不修改",
                auto_complete="new-password",
                on_input=emit.map(v => SetEditUserPassword(v)),
              ),
            ]),
          ]),
          if !eu.error.is_empty() {
            @html.div(
              class="alert alert-danger",
              attrs=@html.Attrs::build().role("alert"),
              eu.error,
            )
          } else {
            @html.nothing
          },
          @html.div(class="form-actions", [
            @html.button(
              type_="submit",
              class="btn btn-primary btn-sm",
              disabled=eu.submitting,
              if eu.submitting { "保存中…" } else { "保存成员修改" },
            ),
          ]),
        ],
      )
  }

  @html.section(class="panel", [
    @html.div(class="panel-header", [
      @html.div([
        @html.h2(id="users-table-heading", class="panel-title", "用户与配额管理"),
        @html.p(
          class="panel-desc",
          "创建新成员账号、设置月/总流量配额上限，或软注销并立即撤销其名下全部凭证",
        ),
      ]),
    ]),
    // Create user form
    @html.form(
      class="subpanel form-stack",
      on_submit=emit(SubmitCreateUser),
      [
        @html.h3(class="subpanel-title", "新建成员账号"),
        @html.div(class="form-grid-5", [
          @html.div(class="field", [
            @html.label(for_="new-user-name", class="field-label", "用户名"),
            @html.input(
              id="new-user-name",
              name="new_username",
              input_type=Text,
              class="input",
              value=uf.username,
              placeholder="alice",
              required=true,
              on_input=emit.map(v => SetUserFormUsername(v)),
              attrs=@html.Attrs::build().spellcheck(false).autocapitalize("none"),
            ),
          ]),
          @html.div(class="field", [
            @html.label(for_="new-user-pw", class="field-label", "初始密码"),
            @html.input(
              id="new-user-pw",
              name="new_password",
              input_type=Password,
              class="input",
              value=uf.password,
              placeholder="至少 6 位",
              auto_complete="new-password",
              required=true,
              on_input=emit.map(v => SetUserFormPassword(v)),
            ),
          ]),
          @html.div(class="field", [
            @html.label(for_="new-user-role", class="field-label", "角色"),
            @html.select(
              id="new-user-role",
              name="new_role",
              class="input",
              on_change=emit.map(v => SetUserFormRole(v)),
              [
                @html.option(value="user", selected=uf.role == "user", "普通成员 (user)"),
                @html.option(value="admin", selected=uf.role == "admin", "管理员 (admin)"),
              ],
            ),
          ]),
          @html.div(class="field", [
            @html.label(for_="new-user-mq", class="field-label", "月配额 (GiB)"),
            @html.input(
              id="new-user-mq",
              input_type=Text,
              class="input",
              value=uf.monthly_quota_gib,
              placeholder="留空不限",
              inputmode="decimal",
              on_input=emit.map(v => SetUserFormMonthlyQuota(v)),
            ),
          ]),
          @html.div(class="field", [
            @html.label(for_="new-user-tq", class="field-label", "总配额 (GiB)"),
            @html.input(
              id="new-user-tq",
              input_type=Text,
              class="input",
              value=uf.total_quota_gib,
              placeholder="留空不限",
              inputmode="decimal",
              on_input=emit.map(v => SetUserFormTotalQuota(v)),
            ),
          ]),
        ]),
        if !uf.error.is_empty() {
          @html.div(
            class="alert alert-danger",
            attrs=@html.Attrs::build().role("alert"),
            uf.error,
          )
        } else {
          @html.nothing
        },
        @html.div(class="form-actions", [
          @html.button(
            type_="submit",
            class="btn btn-primary btn-sm",
            disabled=uf.submitting,
            if uf.submitting { "创建中…" } else { "创建账号" },
          ),
        ]),
      ],
    ),
    edit_drawer,
    if !model.users_error.is_empty() {
      @html.div(
        class="alert alert-danger",
        attrs=@html.Attrs::build().role("alert"),
        model.users_error,
      )
    } else {
      @html.nothing
    },
    if rows.is_empty() {
      @html.div(
        class="empty-state",
        if model.loading_users { "正在加载成员列表…" } else { "暂无成员记录" },
      )
    } else {
      @html.div(
        class="table-wrapper",
        attrs=@html.Attrs::build()
          .tabindex(0)
          .role("region")
          .aria_labelledby("users-table-heading"),
        [
          @html.table(
            class="data-table",
            style=[
              "--label-2:'角色'",
              "--label-3:'状态'",
              "--label-4:'月配额'",
              "--label-5:'总配额'",
              "--label-6:'操作'",
            ],
            [
              @html.thead([
                @html.tr([
                  @html.th(scope=Col, "用户名"),
                  @html.th(scope=Col, "角色"),
                  @html.th(scope=Col, "状态"),
                  @html.th(scope=Col, "月配额"),
                  @html.th(scope=Col, "总配额"),
                  @html.th(scope=Col, "操作"),
                ]),
              ]),
              @html.tbody(rows),
            ],
          ),
        ],
      )
    },
  ])
}

///|
pub fn view_admin_tab(
  model : Model,
  base_domain : String,
  emit : @cmd.Emit[Msg],
) -> @html.Html {
  let effective_domain = if !model.settings.base_domain.is_empty() {
    model.settings.base_domain
  } else if !base_domain.is_empty() {
    base_domain
  } else {
    "-"
  }

  @html.div(class="page-stack", [
    @html.div(class="page-header", [
      @html.div([
        @html.h1(class="page-title", "管理中心"),
        @html.p(
          class="page-subtitle",
          "成员私仓授权、独立受限分享、成员配额管理、系统上游白名单与安全设置",
        ),
      ]),
    ]),
    view_member_grants_panel(model, base_domain, emit),
    view_share_wizard(model, base_domain, emit),
    view_users_panel(model, emit),
    @html.div(class="admin-bottom-grid", [
      // System settings card
      @html.section(class="panel", [
        @html.div(class="panel-header", [
          @html.div([
            @html.h2(class="panel-title", "系统配置"),
            @html.p(
              class="panel-desc",
              "查看部署基础域名、Docker Hub 兜底状态并维护允许的额外上游域名",
            ),
          ]),
        ]),
        @html.div(class="kv-list", [
          @html.div(class="kv-row", [
            @html.span(class="kv-key", "基础域名 (BASE_DOMAIN)"),
            @html.code(class="kv-val mono-text", effective_domain),
          ]),
          @html.div(class="kv-row", [
            @html.span(class="kv-key", "Docker Hub 匿名兜底账号"),
            @html.span(
              class=if model.settings.docker_hub_fallback_configured {
                "pill pill-ok"
              } else {
                "pill pill-neutral"
              },
              if model.settings.docker_hub_fallback_configured {
                "已配置"
              } else {
                "未配置（默认关闭）"
              },
            ),
          ]),
        ]),
        @html.form(
          class="form-stack",
          on_submit=emit(SubmitSaveSettings),
          [
            @html.div(class="field", [
              @html.label(
                for_="settings-extra-registries",
                class="field-label",
                "额外上游镜像源白名单 (extra_registries)",
              ),
              @html.textarea(
                id="settings-extra-registries",
                name="extra_registries",
                class="input textarea mono-text",
                rows=4,
                value=model.settings_extra_input,
                placeholder="每行或逗号分隔一个域名，例如：\nnvcr.io\nmcr.microsoft.com",
                on_input=emit.map(v => SetSettingsExtraInput(v)),
                @html.nothing,
              ),
              @html.span(
                class="field-hint",
                "内置已支持 Docker Hub、ghcr.io、gcr.io、quay.io、registry.k8s.io 等常用公共源",
              ),
            ]),
            if !model.settings_error.is_empty() {
              @html.div(
                class="alert alert-danger",
                attrs=@html.Attrs::build().role("alert"),
                model.settings_error,
              )
            } else {
              @html.nothing
            },
            @html.div(class="form-actions", [
              @html.button(
                type_="submit",
                class="btn btn-primary",
                disabled=model.saving_settings || model.loading_settings,
                if model.saving_settings { "保存中…" } else { "保存上游配置" },
              ),
            ]),
          ],
        ),
      ]),
      // Change own password card
      @html.section(class="panel", [
        @html.div(class="panel-header", [
          @html.div([
            @html.h2(class="panel-title", "修改当前账号密码"),
            @html.p(
              class="panel-desc",
              "定期轮换管理员密码，修改后当前浏览器会话不受影响",
            ),
          ]),
        ]),
        view_password_change_form(model.password_form, "admin", emit),
      ]),
    ]),
  ])
}
