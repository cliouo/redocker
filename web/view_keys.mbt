///|
/// Tab 2: Access Keys management (personal, mirror, passthrough, share),
/// one-click temporary preset creation, and one-time secret + copyable command modal.

///|
fn count_keys_by_kind(keys : Array[AccessKey], kind : String) -> Int32 {
  if kind == "all" {
    return keys.length()
  }
  let mut count = 0
  for k in keys {
    if k.kind == kind {
      count += 1
    }
  }
  count
}

///|
fn view_ttl_presets(
  selected : KeyPresetTtl,
  on_pick : (KeyPresetTtl) -> @cmd.Cmd,
) -> @html.Html {
  let presets : Array[KeyPresetTtl] = [OneHour, OneDay, SevenDays, Forever]
  let buttons : Array[@html.Html] = []
  for p in presets {
    let active = selected == p
    buttons.push(
      @html.button(
        type_="button",
        class=if active { "preset-btn preset-btn-active" } else { "preset-btn" },
        on_click=on_pick(p),
        attrs=@html.Attrs::build().aria_pressed(if active { "true" } else { "false" }),
        preset_ttl_label(p),
      ),
    )
  }
  @html.div(class="preset-row", buttons)
}

///|
fn view_quota_presets(
  selected : KeyPresetQuota,
  custom_val : String,
  input_id : String,
  on_pick : (KeyPresetQuota) -> @cmd.Cmd,
  on_custom : @cmd.Emit[String],
) -> @html.Html {
  let presets : Array[KeyPresetQuota] = [FiveGiB, TwentyGiB, Unlimited, Custom]
  let buttons : Array[@html.Html] = []
  for p in presets {
    let active = selected == p
    buttons.push(
      @html.button(
        type_="button",
        class=if active { "preset-btn preset-btn-active" } else { "preset-btn" },
        on_click=on_pick(p),
        attrs=@html.Attrs::build().aria_pressed(if active { "true" } else { "false" }),
        preset_quota_label(p),
      ),
    )
  }
  @html.div(class="preset-quota-wrap", [
    @html.div(class="preset-row", buttons),
    if selected == Custom {
      @html.div(class="inline-input-unit", [
        @html.input(
          id=input_id,
          input_type=Text,
          class="input input-sm",
          value=custom_val,
          placeholder="例如 50 或 2.5",
          inputmode="decimal",
          on_input=on_custom,
        ),
        @html.span(class="unit-suffix", "GiB"),
      ])
    } else {
      @html.nothing
    },
  ])
}

///|
fn key_endpoint_summary(key : AccessKey, base_domain : String) -> String {
  let domain = if base_domain.is_empty() {
    "<base_domain>"
  } else {
    base_domain
  }
  match key.kind {
    "mirror" => "https://\{key.subdomain_slug}.\{domain}"
    "passthrough" => "ghcr-\{key.subdomain_slug}.\{domain}"
    "share" => {
      let target = if key.share_registry.is_empty() {
        key.share_repository
      } else {
        "\{key.share_registry}/\{key.share_repository}"
      }
      "登录名 \{key.login_username} · 仅限 \{target}"
    }
    _ => "登录名 \{key.login_username}"
  }
}

///|
fn view_key_card(
  model : Model,
  key : AccessKey,
  base_domain : String,
  is_admin : Bool,
  emit : @cmd.Emit[Msg],
) -> @html.Html {
  let quota = effective_key_quota(key)
  let total_used = key.used_bytes + key.reserved_bytes
  let is_busy = model.key_action_busy_id == Some(key.id)
  let is_editing_quota = model.editing_key_quota_id == Some(key.id)

  let meta_items : Array[@html.Html] = [
    @html.span(
      class="meta-item",
      "有效期：\{if key.expires_at.is_empty() { "永久" } else { format_timestamp_short(key.expires_at) }}",
    ),
    @html.span(
      class="meta-item",
      "最近使用：\{if key.last_used_at.is_empty() { "尚未使用" } else { format_timestamp_short(key.last_used_at) }}",
    ),
  ]
  if is_admin && !key.username.is_empty() {
    meta_items.push(@html.span(class="meta-item", "归属：\{key.username}"))
  }
  if !key.issued_by_username.is_empty() && key.kind == "share" {
    meta_items.push(
      @html.span(class="meta-item", "签发人：\{key.issued_by_username}"),
    )
  }

  @html.article(
    class=if key.enabled { "key-card" } else { "key-card key-card-disabled" },
    [
      @html.div(class="key-card-top", [
        @html.div(class="key-card-title-group", [
          @html.h3(class="key-card-title", key.name),
          @html.span(
            class=key_kind_badge_class(key.kind),
            key_kind_label(key.kind),
          ),
          @html.span(
            class=if key.enabled { "pill pill-ok" } else { "pill pill-danger" },
            if key.enabled { "已启用" } else { "已禁用" },
          ),
        ]),
        @html.div(class="key-card-actions", [
          @html.button(
            type_="button",
            class="btn btn-secondary btn-sm",
            on_click=emit(OpenKeyCommandsModal(key)),
            "使用命令",
          ),
          @html.button(
            type_="button",
            class="btn btn-ghost btn-sm",
            disabled=is_busy,
            on_click=emit(StartEditKeyQuota(key)),
            "配额",
          ),
          @html.button(
            type_="button",
            class="btn btn-ghost btn-sm",
            disabled=is_busy,
            on_click=emit(ToggleKeyEnabled(key)),
            if key.enabled { "禁用" } else { "启用" },
          ),
          @html.button(
            type_="button",
            class="btn btn-danger-ghost btn-sm",
            disabled=is_busy,
            on_click=emit(RequestDeleteKey(key)),
            "撤销",
          ),
        ]),
      ]),
      @html.div(class="key-card-endpoint mono-text", [
        @html.code(key_endpoint_summary(key, base_domain)),
      ]),
      @html.div(class="key-card-metrics", [
        view_quota_meter(total_used, quota),
        if key.reserved_bytes > 0L {
          @html.span(
            class="reserved-hint mono-num",
            "含进行中预占 \{format_bytes(key.reserved_bytes)}",
          )
        } else {
          @html.nothing
        },
      ]),
      if is_editing_quota {
        @html.form(
          class="inline-edit-bar",
          on_submit=emit(SubmitEditKeyQuota(key)),
          [
            @html.label(
              for_="edit-quota-\{key.id}",
              class="inline-edit-label",
              if is_admin { "管理员配额上限 (GiB，留空不限)" } else { "自定义配额上限 (GiB，留空不限)" },
            ),
            @html.input(
              id="edit-quota-\{key.id}",
              input_type=Text,
              class="input input-sm",
              value=model.editing_key_quota_gib,
              placeholder="留空不限",
              inputmode="decimal",
              on_input=emit.map(v => SetEditKeyQuotaInput(v)),
            ),
            @html.button(
              type_="submit",
              class="btn btn-primary btn-sm",
              disabled=is_busy,
              "保存配额",
            ),
            @html.button(
              type_="button",
              class="btn btn-ghost btn-sm",
              on_click=emit(CancelEditKeyQuota),
              "取消",
            ),
          ],
        )
      } else {
        @html.nothing
      },
      @html.div(class="key-card-meta", meta_items),
    ],
  )
}

///|
pub fn view_keys_tab(
  model : Model,
  base_domain : String,
  emit : @cmd.Emit[Msg],
) -> @html.Html {
  let f = model.key_form
  let is_admin = current_is_admin(model)
  let domain_preview = if base_domain.is_empty() {
    "mirror.example.com"
  } else {
    base_domain
  }
  let slug_preview = if f.subdomain_slug.trim().is_empty() {
    "auto-slug"
  } else {
    f.subdomain_slug.trim().to_owned()
  }

  fn kind_option(code : String, title : String, desc : String) -> @html.Html {
    let active = f.kind == code
    @html.button(
      type_="button",
      class=if active { "kind-card kind-card-active" } else { "kind-card" },
      on_click=emit(SetKeyFormKind(code)),
      attrs=@html.Attrs::build().aria_pressed(if active { "true" } else { "false" }),
      [
        @html.span(class=key_kind_badge_class(code), title),
        @html.span(class="kind-card-desc", desc),
      ],
    )
  }

  let kind_cards : Array[@html.Html] = [
    kind_option(
      "personal",
      "个人登录 (personal)",
      "docker login 账号密码，支持公共加速与个人 GHCR 私仓",
    ),
    kind_option(
      "mirror",
      "公开加速子域 (mirror)",
      "免登录 registry-mirrors 专属子域，适合 daemon.json",
    ),
    kind_option(
      "passthrough",
      "GHCR 透传子域 (passthrough)",
      "客户端直传 GitHub PAT，服务端零存储私仓凭据",
    ),
  ]
  if is_admin {
    kind_cards.push(
      @html.button(
        type_="button",
        class="kind-card kind-card-link",
        on_click=emit(SelectTab(TabAdmin)),
        [
          @html.span(class=key_kind_badge_class("share"), "受限私仓分享 (share)"),
          @html.span(
            class="kind-card-desc",
            "前往管理中心单仓库分享向导签发（绑定管理员 PAT）",
          ),
        ],
      ),
    )
  }

  let filtered_keys : Array[AccessKey] = []
  for k in model.keys {
    if model.key_filter == "all" || k.kind == model.key_filter {
      filtered_keys.push(k)
    }
  }

  fn filter_chip(code : String, label : String) -> @html.Html {
    let active = model.key_filter == code
    let count = count_keys_by_kind(model.keys, code)
    @html.button(
      type_="button",
      class=if active { "chip chip-active" } else { "chip" },
      on_click=emit(SetKeyFilter(code)),
      attrs=@html.Attrs::build().aria_pressed(if active { "true" } else { "false" }),
      [
        @html.span(label),
        @html.span(class="chip-count mono-num", count.to_string()),
      ],
    )
  }

  let key_cards : Array[@html.Html] = []
  for k in filtered_keys {
    key_cards.push(view_key_card(model, k, base_domain, is_admin, emit))
  }

  @html.div(class="page-stack", [
    @html.div(class="page-header", [
      @html.div([
        @html.h1(class="page-title", "拉取凭证"),
        @html.p(
          class="page-subtitle",
          "按场景创建个人登录、公开加速子域与 GHCR 透传子域凭证，支持一键复制 Docker 命令",
        ),
      ]),
    ]),
    // Quick create panel
    @html.section(class="panel", [
      @html.div(class="panel-header", [
        @html.div([
          @html.h2(class="panel-title", "一键创建临时凭证"),
          @html.p(
            class="panel-desc",
            "选择类型与预设有效期、配额，创建后立即弹出一次性密钥与可复制命令卡片",
          ),
        ]),
      ]),
      @html.form(
        class="form-stack",
        on_submit=emit(SubmitCreateKey),
        [
          @html.div(class="field", [
            @html.span(class="field-label", "凭证类型"),
            @html.div(class="kind-grid", kind_cards),
          ]),
          @html.div(class="form-grid-2", [
            @html.div(class="field", [
              @html.label(for_="key-name", class="field-label", "凭证名称"),
              @html.input(
                id="key-name",
                name="key_name",
                input_type=Text,
                class="input",
                value=f.name,
                placeholder="例如：本机开发 / CI 临时拉取",
                required=true,
                on_input=emit.map(v => SetKeyFormName(v)),
              ),
            ]),
            if f.kind == "mirror" || f.kind == "passthrough" {
              @html.div(class="field", [
                @html.label(
                  for_="key-slug",
                  class="field-label",
                  "子域标识 (可选，留空自动生成)",
                ),
                @html.input(
                  id="key-slug",
                  name="subdomain_slug",
                  input_type=Text,
                  class="input mono-text",
                  value=f.subdomain_slug,
                  placeholder="例如：dev01",
                  on_input=emit.map(v => SetKeyFormSlug(v)),
                  attrs=@html.Attrs::build()
                    .spellcheck(false)
                    .autocapitalize("none"),
                ),
                @html.span(
                  class="field-hint mono-text",
                  if f.kind == "mirror" {
                    "访问地址：https://\{slug_preview}.\{domain_preview}"
                  } else {
                    "透传地址：ghcr-\{slug_preview}.\{domain_preview}"
                  },
                ),
              ])
            } else {
              @html.div(class="field field-info-box", [
                @html.span(class="field-label", "使用方式预览"),
                @html.code(
                  class="inline-preview mono-text",
                  "docker login \{domain_preview}",
                ),
              ])
            },
          ]),
          @html.div(class="form-grid-2", [
            @html.div(class="field", [
              @html.span(class="field-label", "有效期预设"),
              view_ttl_presets(f.ttl_preset, p => emit(SetKeyFormTtl(p))),
            ]),
            @html.div(class="field", [
              @html.span(class="field-label", "流量配额预设"),
              view_quota_presets(
                f.quota_preset,
                f.custom_quota_gib,
                "key-custom-quota",
                q => emit(SetKeyFormQuota(q)),
                emit.map(v => SetKeyFormCustomQuota(v)),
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
              if f.submitting { "正在签发…" } else { "创建凭证并生成命令" },
            ),
          ]),
        ],
      ),
    ]),
    // Existing keys list
    @html.section(class="panel", [
      @html.div(class="panel-header panel-header-wrap", [
        @html.div([
          @html.h2(class="panel-title", "已签发凭证"),
          @html.p(
            class="panel-desc",
            if is_admin {
              "管理员视图：展示全站所有成员的拉取凭证"
            } else {
              "展示并管理你名下的全部拉取凭证与配额"
            },
          ),
        ]),
        @html.div(class="chip-group", [
          filter_chip("all", "全部"),
          filter_chip("personal", "个人登录"),
          filter_chip("mirror", "公开加速"),
          filter_chip("passthrough", "GHCR 透传"),
          filter_chip("share", "私仓分享"),
        ]),
      ]),
      if !model.keys_error.is_empty() {
        @html.div(
          class="alert alert-danger",
          attrs=@html.Attrs::build().role("alert"),
          model.keys_error,
        )
      } else {
        @html.nothing
      },
      if key_cards.is_empty() {
        @html.div(
          class="empty-state",
          if model.loading_keys {
            "正在加载拉取凭证…"
          } else {
            "暂无符合条件的拉取凭证，可在上方一键创建"
          },
        )
      } else {
        @html.div(class="key-list", key_cards)
      },
    ]),
  ])
}

///|
/// Native <dialog> modal showing one-time secret (on creation) and copyable
/// Docker / daemon.json command cards for all 4 key kinds.
pub fn view_secret_dialog(
  modal : SecretModalData?,
  base_domain : String,
  emit : @cmd.Emit[Msg],
) -> @html.Html {
  let content = match modal {
    None => @html.nothing
    Some(data) => {
      let commands = build_key_commands(
        data.key,
        base_domain,
        data.login_secret,
      )
      let command_cards : Array[@html.Html] = []
      for cmd_block in commands {
        command_cards.push(
          @html.div(class="cmd-card", [
            @html.div(class="cmd-card-header", [
              @html.div([
                @html.strong(class="cmd-card-title", cmd_block.title),
                @html.p(class="cmd-card-subtitle", cmd_block.subtitle),
              ]),
              @html.button(
                type_="button",
                class="btn btn-secondary btn-sm",
                on_click=emit(CopyText(cmd_block.title, cmd_block.code)),
                "一键复制",
              ),
            ]),
            @html.pre(class="cmd-pre", [@html.code(cmd_block.code)]),
          ]),
        )
      }
      let secret_section = match data.login_secret {
        Some(secret) =>
          @html.div(class="secret-reveal-box", [
            @html.div(
              class="alert alert-warn",
              attrs=@html.Attrs::build().role("status"),
              "一次性密钥提示：该登录密码仅在此弹窗展示一次，关闭后系统无法再次查看，请立即复制保存。",
            ),
            @html.div(class="secret-fields", [
              @html.div(class="secret-field-row", [
                @html.span(class="secret-field-label", "登录用户名"),
                @html.code(class="secret-field-val", data.key.login_username),
                @html.button(
                  type_="button",
                  class="btn btn-ghost btn-sm",
                  on_click=emit(CopyText("登录用户名", data.key.login_username)),
                  "复制",
                ),
              ]),
              @html.div(class="secret-field-row", [
                @html.span(class="secret-field-label", "一次性密钥"),
                @html.code(class="secret-field-val secret-highlight", secret),
                @html.button(
                  type_="button",
                  class="btn btn-primary btn-sm",
                  autofocus=true,
                  on_click=emit(CopyText("一次性密钥", secret)),
                  "复制密钥",
                ),
              ]),
            ]),
          ])
        None =>
          if data.key.kind == "personal" || data.key.kind == "share" {
            @html.div(
              class="alert alert-info",
              "出于安全原因，已有凭证不再展示明文密钥。请将命令中的 <你的密钥> 替换为创建时保存的密码。",
            )
          } else {
            @html.nothing
          }
      }

      @html.div(class="dialog-surface", [
        @html.div(class="dialog-header", [
          @html.div(class="dialog-title-wrap", [
            @html.h1(
              id="secret-dialog-title",
              class="dialog-title",
              if data.is_fresh_create {
                "凭证已创建：\{data.key.name}"
              } else {
                "使用命令：\{data.key.name}"
              },
            ),
            @html.span(
              class=key_kind_badge_class(data.key.kind),
              key_kind_label(data.key.kind),
            ),
          ]),
          @html.button(
            type_="button",
            class="btn-icon",
            on_click=emit(DismissSecretModal),
            attrs=@html.Attrs::build().aria_label("关闭弹窗"),
            "×",
          ),
        ]),
        secret_section,
        @html.div(class="cmd-list", command_cards),
        @html.div(class="dialog-actions", [
          @html.button(
            type_="button",
            class="btn btn-primary",
            autofocus=data.login_secret is None,
            on_click=emit(DismissSecretModal),
            if data.login_secret is Some(_) { "我已保存密钥，关闭" } else { "关闭" },
          ),
        ]),
      ])
    }
  }
  @html.dialog(
    id=secret_dialog_id,
    class="modal-dialog modal-dialog-lg",
    closedby="closerequest",
    on_close=emit.map(v => CloseSecretModal(v)),
    attrs=@html.Attrs::build().aria_labelledby("secret-dialog-title"),
    content,
  )
}
