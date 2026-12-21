///|
/// Tab 3: Managed Upstream Private Credentials (GHCR PATs).
/// Never displays plaintext PATs after save; provides live connectivity testing
/// and destructive revocation with explicit share-key invalidation warning.

///|
fn view_cred_card(
  model : Model,
  cred : UpstreamCred,
  is_admin : Bool,
  emit : @cmd.Emit[Msg],
) -> @html.Html {
  let testing = model.testing_cred_id == Some(cred.id)
  let test_banner = match model.cred_test_results.get(cred.id) {
    None => @html.nothing
    Some(res) =>
      @html.div(
        class=if res.ok { "test-result test-result-ok" } else { "test-result test-result-err" },
        attrs=@html.Attrs::build().role("status"),
        [
          @html.span(
            class=if res.ok { "pill pill-ok" } else { "pill pill-danger" },
            if res.ok {
              "连通正常 HTTP \{res.status_code}"
            } else {
              "连通异常 HTTP \{res.status_code}"
            },
          ),
          @html.span(
            class="test-result-msg",
            if res.message.is_empty() {
              if res.ok { "GHCR 鉴权验证通过" } else { "上游鉴权被拒绝" }
            } else {
              res.message
            },
          ),
        ],
      )
  }

  let scope_label = if cred.repo_prefix.is_empty() {
    "全仓库匹配（默认）"
  } else {
    "前缀：\{cred.repo_prefix}"
  }

  @html.article(class="cred-card", [
    @html.div(class="cred-card-top", [
      @html.div(class="cred-card-title-group", [
        @html.h3(class="key-card-title", cred.name),
        @html.span(class="pill pill-mirror", cred.registry),
        @html.span(class="pill pill-neutral", scope_label),
      ]),
      @html.div(class="key-card-actions", [
        @html.button(
          type_="button",
          class="btn btn-secondary btn-sm",
          disabled=testing,
          on_click=emit(TestCred(cred.id)),
          if testing { "测试中…" } else { "连通性测试" },
        ),
        @html.button(
          type_="button",
          class="btn btn-danger-ghost btn-sm",
          disabled=testing,
          on_click=emit(RequestDeleteCred(cred)),
          "撤销删除",
        ),
      ]),
    ]),
    @html.div(class="cred-meta-grid", [
      @html.div(class="cred-meta-item", [
        @html.span(class="cred-meta-label", "GitHub 用户名"),
        @html.code(class="mono-text", cred.upstream_username),
      ]),
      @html.div(class="cred-meta-item", [
        @html.span(class="cred-meta-label", "加密 PAT 状态"),
        @html.code(class="mono-text text-muted", "ghp_•••••••••••• (v\{cred.version})"),
      ]),
      @html.div(class="cred-meta-item", [
        @html.span(class="cred-meta-label", "更新时间"),
        @html.span(
          class="mono-num text-muted",
          format_timestamp_short(
            if cred.updated_at.is_empty() {
              cred.created_at
            } else {
              cred.updated_at
            },
          ),
        ),
      ]),
      if is_admin && !cred.username.is_empty() {
        @html.div(class="cred-meta-item", [
          @html.span(class="cred-meta-label", "归属账号"),
          @html.span(cred.username),
        ])
      } else {
        @html.nothing
      },
    ]),
    test_banner,
  ])
}

///|
pub fn view_creds_tab(model : Model, emit : @cmd.Emit[Msg]) -> @html.Html {
  let f = model.cred_form
  let is_admin = current_is_admin(model)
  let pat_type : @html.InputType = if f.show_password { Text } else { Password }

  let cred_cards : Array[@html.Html] = []
  for c in model.creds {
    cred_cards.push(view_cred_card(model, c, is_admin, emit))
  }
  let my_uid = match model.session {
    Some(s) => s.user.id
    None => -1L
  }
  let my_grant_cards : Array[@html.Html] = []
  for g in model.grants {
    if g.grantee_user_id == my_uid {
      let exp_s = match g.expires_at {
        Some(ts) => "有效期至 \{format_timestamp_short(ts)}"
        None => "永久有效"
      }
      my_grant_cards.push(
        @html.article(class="cred-card", [
          @html.div(class="cred-card-top", [
            @html.div(class="cred-card-title-group", [
              @html.code(class="mono-text", "\{g.registry}/\{g.repo_scope}"),
              @html.span(
                class=if g.enabled { "pill pill-ok" } else { "pill pill-danger" },
                if g.enabled { "生效中 · \{exp_s}" } else { "已暂停" },
              ),
            ]),
          ]),
          @html.p(
            class="panel-desc",
            "由管理员「\{g.granted_by_username}」直接授权，无需配置 PAT，使用你的个人 docker login 即可直接拉取该范围全部私有镜像。",
          ),
        ]),
      )
    }
  }

  @html.div(class="page-stack", [
    @html.div(class="page-header", [
      @html.div([
        @html.h1(class="page-title", "我的私有仓库 Key（GHCR）"),
        @html.p(
          class="page-subtitle",
          "托管加密的 GitHub Classic PAT，或查看管理员直接授予你的私仓拉取权限",
        ),
      ]),
    ]),
    if !my_grant_cards.is_empty() {
      @html.section(class="panel panel-accent", [
        @html.div(class="panel-header", [
          @html.div([
            @html.h2(class="panel-title", "管理员授予我的私仓权限"),
            @html.p(
              class="panel-desc",
              "以下私有仓库范围已直接授权给你的账号，无需再配置 GHCR Key",
            ),
          ]),
        ]),
        @html.div(class="key-list", my_grant_cards),
      ])
    } else {
      @html.nothing
    },
    @html.div(class="alert alert-info", [
      @html.strong("安全说明："),
      @html.text(
        "建议使用仅勾选 read:packages 权限的 Classic PAT。PAT 提交后立即在服务端使用主密钥加密落库，界面与接口永不回显明文；撤销后关联的受限私仓分享 Key 将同步失效。",
      ),
    ]),
    // Add GHCR PAT form
    @html.section(class="panel", [
      @html.div(class="panel-header", [
        @html.div([
          @html.h2(class="panel-title", "添加 GHCR 私有仓库 Key"),
          @html.p(
            class="panel-desc",
            "按组织前缀（如 my-org/）配置多个 PAT 时，拉取会自动匹配最长前缀",
          ),
        ]),
      ]),
      @html.form(
        class="form-stack",
        on_submit=emit(SubmitCreateCred),
        [
          @html.div(class="form-grid-2", [
            @html.div(class="field", [
              @html.label(for_="cred-name", class="field-label", "凭证名称"),
              @html.input(
                id="cred-name",
                name="cred_name",
                input_type=Text,
                class="input",
                value=f.name,
                placeholder="例如：主组织 GHCR 只读 PAT",
                required=true,
                on_input=emit.map(v => SetCredFormName(v)),
              ),
            ]),
            @html.div(class="field", [
              @html.label(for_="cred-registry", class="field-label", "上游仓库域名"),
              @html.input(
                id="cred-registry",
                name="cred_registry",
                input_type=Text,
                class="input mono-text",
                value=f.registry,
                placeholder="ghcr.io",
                required=true,
                on_input=emit.map(v => SetCredFormRegistry(v)),
                attrs=@html.Attrs::build()
                  .spellcheck(false)
                  .autocapitalize("none"),
              ),
            ]),
          ]),
          @html.div(class="form-grid-2", [
            @html.div(class="field", [
              @html.label(for_="cred-user", class="field-label", "GitHub 用户名"),
              @html.input(
                id="cred-user",
                name="upstream_username",
                input_type=Text,
                class="input mono-text",
                value=f.upstream_username,
                placeholder="例如：octocat",
                required=true,
                on_input=emit.map(v => SetCredFormUsername(v)),
                attrs=@html.Attrs::build()
                  .spellcheck(false)
                  .autocorrect("off")
                  .autocapitalize("none"),
              ),
            ]),
            @html.div(class="field", [
              @html.label(
                for_="cred-prefix",
                class="field-label",
                "可选组织 / 仓库前缀",
              ),
              @html.input(
                id="cred-prefix",
                name="repo_prefix",
                input_type=Text,
                class="input mono-text",
                value=f.repo_prefix,
                placeholder="留空匹配全部，或填写 my-org/",
                on_input=emit.map(v => SetCredFormRepoPrefix(v)),
                attrs=@html.Attrs::build()
                  .spellcheck(false)
                  .autocapitalize("none"),
              ),
            ]),
          ]),
          @html.div(class="field", [
            @html.label(
              for_="cred-pat",
              class="field-label",
              "GitHub Classic PAT（仅需 read:packages）",
            ),
            @html.div(class="password-field", [
              @html.input(
                id="cred-pat",
                name="upstream_pat",
                input_type=pat_type,
                class="input input-with-toggle mono-text",
                value=f.password,
                placeholder="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                auto_complete="off",
                required=true,
                on_input=emit.map(v => SetCredFormPassword(v)),
                attrs=@html.Attrs::build()
                  .spellcheck(false)
                  .autocorrect("off")
                  .autocapitalize("none"),
              ),
              @html.button(
                type_="button",
                class="password-toggle",
                on_click=emit(ToggleCredPasswordVisible),
                attrs=@html.Attrs::build()
                  .aria_label(if f.show_password { "隐藏 PAT" } else { "显示 PAT" })
                  .aria_pressed(if f.show_password { "true" } else { "false" }),
                if f.show_password { "隐藏" } else { "显示" },
              ),
            ]),
          ]),
          if !f.error.is_empty() {
            @html.div(
              class="alert alert-danger",
              attrs=@html.Attrs::build().role("alert"),
              f.error,
            )
          } else {
            @html.nothing
          },
          @html.div(class="form-actions", [
            @html.button(
              type_="submit",
              class="btn btn-primary",
              disabled=f.submitting,
              if f.submitting { "正在加密保存…" } else { "加密保存 Key" },
            ),
          ]),
        ],
      ),
    ]),
    // Existing creds list
    @html.section(class="panel", [
      @html.div(class="panel-header", [
        @html.div([
          @html.h2(class="panel-title", "已托管的私有仓库 Key"),
          @html.p(
            class="panel-desc",
            "可随时点击「连通性测试」验证 PAT 是否仍然有效",
          ),
        ]),
      ]),
      if !model.creds_error.is_empty() {
        @html.div(
          class="alert alert-danger",
          attrs=@html.Attrs::build().role("alert"),
          model.creds_error,
        )
      } else {
        @html.nothing
      },
      if cred_cards.is_empty() {
        @html.div(
          class="empty-state",
          if model.loading_creds {
            "正在加载私有仓库 Key…"
          } else {
            "尚未添加任何私有仓库 Key"
          },
        )
      } else {
        @html.div(class="key-list", cred_cards)
      },
    ]),
  ])
}
