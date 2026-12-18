///|
/// Login view for admin.<BASE_DOMAIN>.
/// Follows modern sign-in form best practices: semantic <form>, explicit labels,
/// autocomplete="username" / "current-password", spellcheck/autocorrect disabled
/// on username, show/hide password toggle, and accessible error announcement.

///|
pub fn view_login_page(model : Model, emit : @cmd.Emit[Msg]) -> @html.Html {
  let password_input_type : @html.InputType = if model.login_show_password {
    Text
  } else {
    Password
  }
  let pw_toggle_label = if model.login_show_password {
    "隐藏密码"
  } else {
    "显示密码"
  }
  @html.main_(class="login-page", [
    @html.section(class="login-card", [
      @html.div(class="login-brand", [
        @html.div(class="login-brand-row", [
          @html.span(class="brand-mark brand-mark-lg", "redocker"),
          @html.span(class="brand-version", "v2"),
        ]),
        @html.h1(class="login-title", "登录镜像加速管理台"),
        @html.p(
          class="login-subtitle",
          "管理拉取凭证、流量配额、私有 GHCR Key 与受限单仓分享。",
        ),
      ]),
      if !model.login_error.is_empty() {
        @html.div(
          class="alert alert-danger",
          attrs=@html.Attrs::build().role("alert").aria_live("polite"),
          model.login_error,
        )
      } else {
        @html.nothing
      },
      @html.form(
        class="form-stack",
        on_submit=emit(SubmitLogin),
        [
          @html.div(class="field", [
            @html.label(
              for_="login-username",
              class="field-label",
              "用户名",
            ),
            @html.input(
              id="login-username",
              name="username",
              input_type=Text,
              class="input",
              value=model.login_username,
              placeholder="输入账号名称",
              auto_complete="username",
              required=true,
              autofocus=true,
              on_input=emit.map(v => LoginUsernameInput(v)),
              attrs=@html.Attrs::build()
                .spellcheck(false)
                .autocorrect("off")
                .autocapitalize("none")
                .enterkeyhint("next"),
            ),
          ]),
          @html.div(class="field", [
            @html.label(
              for_="login-password",
              class="field-label",
              "密码",
            ),
            @html.div(class="password-field", [
              @html.input(
                id="login-password",
                name="password",
                input_type=password_input_type,
                class="input input-with-toggle",
                value=model.login_password,
                placeholder="输入登录密码",
                auto_complete="current-password",
                required=true,
                on_input=emit.map(v => LoginPasswordInput(v)),
                attrs=@html.Attrs::build().enterkeyhint("done"),
              ),
              @html.button(
                type_="button",
                class="password-toggle",
                on_click=emit(ToggleLoginPasswordVisible),
                attrs=@html.Attrs::build()
                  .aria_label(pw_toggle_label)
                  .aria_pressed(
                    if model.login_show_password { "true" } else { "false" },
                  ),
                if model.login_show_password { "隐藏" } else { "显示" },
              ),
            ]),
          ]),
          @html.button(
            type_="submit",
            class="btn btn-primary btn-block",
            disabled=model.login_busy,
            if model.login_busy { "正在登录…" } else { "登录控制台" },
          ),
        ],
      ),
      @html.div(class="login-footer", [
        @html.span(class="login-hint", "会话使用同源 HttpOnly Cookie 与 CSRF 保护"),
        @html.button(
          type_="button",
          class="btn-link",
          on_click=emit(RetryBoot),
          "重新检测会话",
        ),
      ]),
    ]),
  ])
}
