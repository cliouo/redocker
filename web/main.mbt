///|
/// Main Rabbita TEA application state, message routing, update logic,
/// modal/clipboard commands, and top-level shell for redocker v2.

///|
pub let secret_dialog_id : String = "redocker-secret-dialog"

///|
pub let confirm_dialog_id : String = "redocker-confirm-dialog"

///|
pub let password_dialog_id : String = "redocker-password-dialog"

///|
#derive(Eq, @debug.Debug)
pub(all) enum AuthViewState {
  Booting
  LoggedOut
  Authenticated
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum ConsoleTab {
  TabDashboard
  TabKeys
  TabCreds
  TabAdmin
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum ToastKind {
  ToastSuccess
  ToastError
  ToastInfo
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct ToastNotice {
  id : Int32
  kind : ToastKind
  text : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct SecretModalData {
  key : AccessKey
  login_secret : String?
  is_fresh_create : Bool
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum ConfirmTarget {
  ConfirmDeleteKey(Int64, String)
  ConfirmDeleteCred(Int64, String)
  ConfirmDeleteUser(Int64, String)
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct KeyCreateForm {
  kind : String
  name : String
  subdomain_slug : String
  ttl_preset : KeyPresetTtl
  quota_preset : KeyPresetQuota
  custom_quota_gib : String
  submitting : Bool
  error : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct CredCreateForm {
  name : String
  registry : String
  repo_prefix : String
  upstream_username : String
  password : String
  show_password : Bool
  submitting : Bool
  error : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct ShareWizardForm {
  cred_id_str : String
  share_registry : String
  share_repository : String
  recipient_user_id_str : String
  name : String
  ttl_preset : KeyPresetTtl
  quota_preset : KeyPresetQuota
  custom_quota_gib : String
  submitting : Bool
  error : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct CredGrantForm {
  cred_id_str : String
  grantee_user_id_str : String
  registry : String
  repo_scope : String
  ttl_preset : KeyPresetTtl
  submitting : Bool
  error : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct UserCreateForm {
  username : String
  password : String
  role : String
  monthly_quota_gib : String
  total_quota_gib : String
  submitting : Bool
  error : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct UserEditForm {
  user_id : Int64
  username : String
  enabled : Bool
  monthly_quota_gib : String
  total_quota_gib : String
  new_password : String
  submitting : Bool
  error : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct PasswordChangeForm {
  current_password : String
  new_password : String
  confirm_password : String
  submitting : Bool
  error : String
  success : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct Model {
  auth_state : AuthViewState
  session : AuthSession?
  active_tab : ConsoleTab
  // Login state
  login_username : String
  login_password : String
  login_show_password : Bool
  login_busy : Bool
  login_error : String
  // Dashboard data
  overview : OverviewStats
  events : Array[PullEvent]
  event_filter : String
  loading_dashboard : Bool
  dashboard_error : String
  // Keys data
  keys : Array[AccessKey]
  key_filter : String
  loading_keys : Bool
  keys_error : String
  key_form : KeyCreateForm
  editing_key_quota_id : Int64?
  editing_key_quota_gib : String
  key_action_busy_id : Int64?
  // Upstream creds data
  creds : Array[UpstreamCred]
  loading_creds : Bool
  creds_error : String
  cred_form : CredCreateForm
  testing_cred_id : Int64?
  cred_test_results : Map[Int64, TestCredResult]
  // Member credential grants (admin grants PAT org/* access to member)
  grants : Array[CredGrant]
  loading_grants : Bool
  grants_error : String
  grant_form : CredGrantForm
  grant_action_busy_id : Int64?
  // Admin data
  users : Array[UserInfo]
  loading_users : Bool
  users_error : String
  user_form : UserCreateForm
  editing_user : UserEditForm?
  share_form : ShareWizardForm
  settings : SettingsInfo
  settings_extra_input : String
  loading_settings : Bool
  saving_settings : Bool
  settings_error : String
  // Password change (shared between modal and admin panel)
  password_form : PasswordChangeForm
  password_modal_open : Bool
  // Modals & toast
  secret_modal : SecretModalData?
  confirm_modal : ConfirmTarget?
  confirm_busy : Bool
  toast : ToastNotice?
  next_toast_id : Int32
}

///|
pub fn initial_key_form() -> KeyCreateForm {
  {
    kind: "personal",
    name: "",
    subdomain_slug: "",
    ttl_preset: OneDay,
    quota_preset: TwentyGiB,
    custom_quota_gib: "",
    submitting: false,
    error: "",
  }
}

///|
pub fn initial_cred_form() -> CredCreateForm {
  {
    name: "",
    registry: "ghcr.io",
    repo_prefix: "",
    upstream_username: "",
    password: "",
    show_password: false,
    submitting: false,
    error: "",
  }
}

///|
pub fn initial_share_form() -> ShareWizardForm {
  {
    cred_id_str: "",
    share_registry: "ghcr.io",
    share_repository: "",
    recipient_user_id_str: "",
    name: "",
    ttl_preset: SevenDays,
    quota_preset: FiveGiB,
    custom_quota_gib: "",
    submitting: false,
    error: "",
  }
}

///|
pub fn initial_grant_form() -> CredGrantForm {
  {
    cred_id_str: "",
    grantee_user_id_str: "",
    registry: "ghcr.io",
    repo_scope: "",
    ttl_preset: Forever,
    submitting: false,
    error: "",
  }
}

///|
pub fn initial_user_form() -> UserCreateForm {
  {
    username: "",
    password: "",
    role: "user",
    monthly_quota_gib: "",
    total_quota_gib: "",
    submitting: false,
    error: "",
  }
}

///|
pub fn initial_password_form() -> PasswordChangeForm {
  {
    current_password: "",
    new_password: "",
    confirm_password: "",
    submitting: false,
    error: "",
    success: "",
  }
}

///|
pub fn initial_model() -> Model {
  {
    auth_state: Booting,
    session: None,
    active_tab: TabDashboard,
    login_username: "",
    login_password: "",
    login_show_password: false,
    login_busy: false,
    login_error: "",
    overview: empty_overview(),
    events: [],
    event_filter: "all",
    loading_dashboard: false,
    dashboard_error: "",
    keys: [],
    key_filter: "all",
    loading_keys: false,
    keys_error: "",
    key_form: initial_key_form(),
    editing_key_quota_id: None,
    editing_key_quota_gib: "",
    key_action_busy_id: None,
    creds: [],
    loading_creds: false,
    creds_error: "",
    cred_form: initial_cred_form(),
    testing_cred_id: None,
    cred_test_results: Map([]),
    grants: [],
    loading_grants: false,
    grants_error: "",
    grant_form: initial_grant_form(),
    grant_action_busy_id: None,
    users: [],
    loading_users: false,
    users_error: "",
    user_form: initial_user_form(),
    editing_user: None,
    share_form: initial_share_form(),
    settings: empty_settings(""),
    settings_extra_input: "",
    loading_settings: false,
    saving_settings: false,
    settings_error: "",
    password_form: initial_password_form(),
    password_modal_open: false,
    secret_modal: None,
    confirm_modal: None,
    confirm_busy: false,
    toast: None,
    next_toast_id: 1,
  }
}

///|
pub(all) enum Msg {
  // Boot & auth
  BootMeLoaded(ApiOutcome[AuthSession])
  RetryBoot
  LoginUsernameInput(String)
  LoginPasswordInput(String)
  ToggleLoginPasswordVisible
  SubmitLogin
  LoginDone(ApiOutcome[AuthSession])
  ClickLogout
  LogoutDone(ApiOutcome[Bool])
  // Navigation & refresh
  SelectTab(ConsoleTab)
  RefreshActiveTab
  // Dashboard
  OverviewLoaded(ApiOutcome[OverviewStats])
  EventsLoaded(ApiOutcome[Array[PullEvent]])
  SetEventFilter(String)
  // Keys
  KeysLoaded(ApiOutcome[Array[AccessKey]])
  SetKeyFilter(String)
  SetKeyFormKind(String)
  SetKeyFormName(String)
  SetKeyFormSlug(String)
  SetKeyFormTtl(KeyPresetTtl)
  SetKeyFormQuota(KeyPresetQuota)
  SetKeyFormCustomQuota(String)
  SubmitCreateKey
  KeyCreated(ApiOutcome[CreateKeyResult])
  ToggleKeyEnabled(AccessKey)
  StartEditKeyQuota(AccessKey)
  CancelEditKeyQuota
  SetEditKeyQuotaInput(String)
  SubmitEditKeyQuota(AccessKey)
  KeyPatched(ApiOutcome[AccessKey])
  OpenKeyCommandsModal(AccessKey)
  RequestDeleteKey(AccessKey)
  KeyDeleted(Int64, ApiOutcome[Bool])
  // Upstream creds
  CredsLoaded(ApiOutcome[Array[UpstreamCred]])
  SetCredFormName(String)
  SetCredFormRegistry(String)
  SetCredFormRepoPrefix(String)
  SetCredFormUsername(String)
  SetCredFormPassword(String)
  ToggleCredPasswordVisible
  SubmitCreateCred
  CredCreated(ApiOutcome[UpstreamCred])
  TestCred(Int64)
  CredTested(Int64, ApiOutcome[TestCredResult])
  RequestDeleteCred(UpstreamCred)
  CredDeleted(Int64, ApiOutcome[Bool])
  // Admin: share wizard
  SetShareCredId(String)
  SetShareRegistry(String)
  SetShareRepository(String)
  SetShareRecipientUserId(String)
  SetShareName(String)
  SetShareTtl(KeyPresetTtl)
  SetShareQuota(KeyPresetQuota)
  SetShareCustomQuota(String)
  SubmitShareWizard
  ShareKeyCreated(ApiOutcome[CreateKeyResult])
  // Admin & Member: upstream credential grants
  GrantsLoaded(ApiOutcome[Array[CredGrant]])
  SetGrantCredId(String)
  SetGrantGranteeUserId(String)
  SetGrantRegistry(String)
  SetGrantRepoScope(String)
  SetGrantTtl(KeyPresetTtl)
  SubmitCreateGrant
  GrantCreated(ApiOutcome[CredGrant])
  ToggleGrantEnabled(CredGrant)
  GrantToggled(Int64, ApiOutcome[CredGrant])
  DeleteGrant(Int64)
  GrantDeleted(Int64, ApiOutcome[Bool])
  // Admin: users
  UsersLoaded(ApiOutcome[Array[UserInfo]])
  SetUserFormUsername(String)
  SetUserFormPassword(String)
  SetUserFormRole(String)
  SetUserFormMonthlyQuota(String)
  SetUserFormTotalQuota(String)
  SubmitCreateUser
  UserCreated(ApiOutcome[UserInfo])
  StartEditUser(UserInfo)
  CancelEditUser
  SetEditUserEnabled(Bool)
  SetEditUserMonthlyQuota(String)
  SetEditUserTotalQuota(String)
  SetEditUserPassword(String)
  SubmitEditUser
  ToggleUserEnabledQuick(UserInfo)
  UserPatched(ApiOutcome[UserInfo])
  RequestDeleteUser(UserInfo)
  UserDeleted(Int64, ApiOutcome[Bool])
  // Admin: settings
  SettingsLoaded(ApiOutcome[SettingsInfo])
  SetSettingsExtraInput(String)
  SubmitSaveSettings
  SettingsSaved(ApiOutcome[Bool])
  // Password change
  OpenPasswordModal
  ClosePasswordModal(String)
  DismissPasswordModal
  SetCurrentPasswordInput(String)
  SetNewPasswordInput(String)
  SetConfirmPasswordInput(String)
  SubmitChangePassword
  PasswordChanged(ApiOutcome[Bool])
  // Modals & clipboard & toast
  CloseSecretModal(String)
  DismissSecretModal
  CloseConfirmModal(String)
  DismissConfirmModal
  ConfirmProceed
  CopyText(String, String)
  CopiedOk(String)
  CopyFailed(String)
  DismissToast(Int32)
}

///|
fn current_csrf(model : Model) -> String {
  match model.session {
    Some(s) => s.csrf_token
    None => ""
  }
}

///|
fn current_is_admin(model : Model) -> Bool {
  match model.session {
    Some(s) => s.user.is_admin()
    None => false
  }
}

///|
fn current_base_domain(model : Model) -> String {
  match model.session {
    Some(s) =>
      if !s.base_domain.is_empty() {
        s.base_domain
      } else {
        model.settings.base_domain
      }
    None => ""
  }
}

///|
fn push_toast(
  model : Model,
  kind : ToastKind,
  text : String,
  emit : @cmd.Emit[Msg],
) -> (Model, @cmd.Cmd) {
  let id = model.next_toast_id
  let next_model = {
    ..model,
    toast: Some({ id, kind, text }),
    next_toast_id: id + 1,
  }
  (next_model, @rabbita.delay(emit(DismissToast(id)), 4000))
}

///|
fn handle_session_expired(
  model : Model,
  reason : String,
) -> (Model, @cmd.Cmd) {
  let clean = initial_model()
  let msg = if reason.is_empty() {
    "登录状态已过期，请重新登录"
  } else {
    "登录状态已过期：\{reason}"
  }
  (
    {
      ..clean,
      auth_state: LoggedOut,
      login_error: msg,
      next_toast_id: model.next_toast_id,
    },
    @cmd.batch([
      @dialog.close(secret_dialog_id),
      @dialog.close(confirm_dialog_id),
      @dialog.close(password_dialog_id),
    ]),
  )
}

///|
pub fn admin_shareable_creds(model : Model) -> Array[UpstreamCred] {
  match model.session {
    None => model.creds
    Some(s) => {
      let own : Array[UpstreamCred] = []
      for c in model.creds {
        if c.user_id == s.user.id {
          own.push(c)
        }
      }
      if own.is_empty() { model.creds } else { own }
    }
  }
}

///|
fn sync_share_form_defaults(model : Model) -> Model {
  let sf = model.share_form
  let shareable = admin_shareable_creds(model)
  let next_cred = if sf.cred_id_str.is_empty() && shareable.length() > 0 {
    shareable[0].id.to_string()
  } else {
    sf.cred_id_str
  }
  let next_user = if sf.recipient_user_id_str.is_empty() &&
    model.users.length() > 0 {
    // Prefer first enabled user if available
    let mut chosen = model.users[0].id.to_string()
    for u in model.users {
      if u.enabled {
        chosen = u.id.to_string()
        break
      }
    }
    chosen
  } else {
    sf.recipient_user_id_str
  }
  let gf = model.grant_form
  let next_grant_cred = if gf.cred_id_str.is_empty() && shareable.length() > 0 {
    shareable[0].id.to_string()
  } else {
    gf.cred_id_str
  }
  let next_grant_user = if gf.grantee_user_id_str.is_empty() &&
    model.users.length() > 0 {
    let mut chosen = model.users[0].id.to_string()
    // Prefer first enabled non-admin member (e.g. zoomgod) for member grant!
    for u in model.users {
      if u.enabled && u.role != "admin" {
        chosen = u.id.to_string()
        break
      }
    }
    chosen
  } else {
    gf.grantee_user_id_str
  }
  if next_cred == sf.cred_id_str &&
    next_user == sf.recipient_user_id_str &&
    next_grant_cred == gf.cred_id_str &&
    next_grant_user == gf.grantee_user_id_str {
    model
  } else {
    {
      ..model,
      share_form: {
        ..sf,
        cred_id_str: next_cred,
        recipient_user_id_str: next_user,
      },
      grant_form: {
        ..gf,
        cred_id_str: next_grant_cred,
        grantee_user_id_str: next_grant_user,
      },
    }
  }
}

///|
fn load_after_auth_cmds(
  is_admin : Bool,
  emit : @cmd.Emit[Msg],
) -> @cmd.Cmd {
  let cmds : Array[@cmd.Cmd] = [
    api_get_overview(res => emit(OverviewLoaded(res))),
    api_get_events(50, res => emit(EventsLoaded(res))),
    api_get_keys(res => emit(KeysLoaded(res))),
    api_get_upstream_creds(res => emit(CredsLoaded(res))),
    api_get_cred_grants(res => emit(GrantsLoaded(res))),
  ]
  if is_admin {
    cmds.push(api_get_users(res => emit(UsersLoaded(res))))
    cmds.push(api_get_settings(res => emit(SettingsLoaded(res))))
  }
  @cmd.batch(cmds)
}

///|
fn refresh_tab_cmds(
  tab : ConsoleTab,
  is_admin : Bool,
  emit : @cmd.Emit[Msg],
) -> @cmd.Cmd {
  match tab {
    TabDashboard =>
      @cmd.batch([
        api_get_overview(res => emit(OverviewLoaded(res))),
        api_get_events(50, res => emit(EventsLoaded(res))),
      ])
    TabKeys => api_get_keys(res => emit(KeysLoaded(res)))
    TabCreds =>
      @cmd.batch([
        api_get_upstream_creds(res => emit(CredsLoaded(res))),
        api_get_cred_grants(res => emit(GrantsLoaded(res))),
      ])
    TabAdmin =>
      if is_admin {
        @cmd.batch([
          api_get_users(res => emit(UsersLoaded(res))),
          api_get_upstream_creds(res => emit(CredsLoaded(res))),
          api_get_cred_grants(res => emit(GrantsLoaded(res))),
          api_get_settings(res => emit(SettingsLoaded(res))),
          api_get_keys(res => emit(KeysLoaded(res))),
        ])
      } else {
        @cmd.none
      }
  }
}

///|
fn upsert_key(keys : Array[AccessKey], updated : AccessKey) -> Array[AccessKey] {
  let out : Array[AccessKey] = []
  let mut replaced = false
  for k in keys {
    if k.id == updated.id {
      out.push(updated)
      replaced = true
    } else {
      out.push(k)
    }
  }
  if !replaced {
    let prepended : Array[AccessKey] = [updated]
    for k in out {
      prepended.push(k)
    }
    return prepended
  }
  out
}

///|
fn remove_key_by_id(keys : Array[AccessKey], key_id : Int64) -> Array[AccessKey] {
  let out : Array[AccessKey] = []
  for k in keys {
    if k.id != key_id {
      out.push(k)
    }
  }
  out
}

///|
fn remove_cred_by_id(
  creds : Array[UpstreamCred],
  cred_id : Int64,
) -> Array[UpstreamCred] {
  let out : Array[UpstreamCred] = []
  for c in creds {
    if c.id != cred_id {
      out.push(c)
    }
  }
  out
}

///|
fn upsert_user(users : Array[UserInfo], updated : UserInfo) -> Array[UserInfo] {
  let out : Array[UserInfo] = []
  let mut replaced = false
  for u in users {
    if u.id == updated.id {
      out.push(updated)
      replaced = true
    } else {
      out.push(u)
    }
  }
  if !replaced {
    out.push(updated)
  }
  out
}

///|
pub fn update(
  model : Model,
  msg : Msg,
  emit : @cmd.Emit[Msg],
) -> (Model, @cmd.Cmd) {
  match msg {
    BootMeLoaded(ApiOk(session)) => {
      let is_admin = session.user.is_admin()
      let next_model = {
        ..model,
        auth_state: Authenticated,
        session: Some(session),
        login_error: "",
        loading_dashboard: true,
        loading_keys: true,
        loading_creds: true,
        loading_users: is_admin,
        loading_settings: is_admin,
      }
      (next_model, load_after_auth_cmds(is_admin, emit))
    }
    BootMeLoaded(ApiUnauthorized(_)) =>
      ({ ..model, auth_state: LoggedOut, session: None, login_error: "" }, @cmd.none)
    BootMeLoaded(ApiErr(_, err)) =>
      (
        {
          ..model,
          auth_state: LoggedOut,
          session: None,
          login_error: "无法连接服务端：\{err}",
        },
        @cmd.none,
      )
    RetryBoot =>
      (
        { ..model, auth_state: Booting, login_error: "" },
        api_get_me(res => emit(BootMeLoaded(res))),
      )
    LoginUsernameInput(v) =>
      ({ ..model, login_username: v, login_error: "" }, @cmd.none)
    LoginPasswordInput(v) =>
      ({ ..model, login_password: v, login_error: "" }, @cmd.none)
    ToggleLoginPasswordVisible =>
      (
        { ..model, login_show_password: !model.login_show_password },
        @cmd.none,
      )
    SubmitLogin => {
      let user = model.login_username.trim().to_owned()
      let pass = model.login_password
      if user.is_empty() {
        return ({ ..model, login_error: "请输入用户名" }, @cmd.none)
      }
      if pass.is_empty() {
        return ({ ..model, login_error: "请输入密码" }, @cmd.none)
      }
      if model.login_busy {
        return (model, @cmd.none)
      }
      (
        { ..model, login_busy: true, login_error: "" },
        api_login(user, pass, res => emit(LoginDone(res))),
      )
    }
    LoginDone(ApiOk(session)) => {
      let is_admin = session.user.is_admin()
      let next_model = {
        ..model,
        auth_state: Authenticated,
        session: Some(session),
        active_tab: TabDashboard,
        login_password: "",
        login_show_password: false,
        login_busy: false,
        login_error: "",
        loading_dashboard: true,
        loading_keys: true,
        loading_creds: true,
        loading_users: is_admin,
        loading_settings: is_admin,
      }
      (next_model, load_after_auth_cmds(is_admin, emit))
    }
    LoginDone(ApiUnauthorized(err)) =>
      (
        {
          ..model,
          login_busy: false,
          login_error: if err.is_empty() {
            "用户名或密码错误"
          } else {
            err
          },
        },
        @cmd.none,
      )
    LoginDone(ApiErr(_, err)) =>
      ({ ..model, login_busy: false, login_error: err }, @cmd.none)
    ClickLogout =>
      (
        model,
        api_logout(current_csrf(model), res => emit(LogoutDone(res))),
      )
    LogoutDone(_) => {
      let fresh = initial_model()
      (
        { ..fresh, auth_state: LoggedOut, next_toast_id: model.next_toast_id },
        @cmd.batch([
          @dialog.close(secret_dialog_id),
          @dialog.close(confirm_dialog_id),
          @dialog.close(password_dialog_id),
        ]),
      )
    }
    SelectTab(tab) => {
      let is_admin = current_is_admin(model)
      let safe_tab = match tab {
        TabAdmin => if is_admin { TabAdmin } else { TabDashboard }
        other => other
      }
      let next_model = match safe_tab {
        TabDashboard =>
          { ..model, active_tab: safe_tab, loading_dashboard: true }
        TabKeys => { ..model, active_tab: safe_tab, loading_keys: true }
        TabCreds => { ..model, active_tab: safe_tab, loading_creds: true }
        TabAdmin =>
          {
            ..model,
            active_tab: safe_tab,
            loading_users: true,
            loading_settings: true,
          }
      }
      (next_model, refresh_tab_cmds(safe_tab, is_admin, emit))
    }
    RefreshActiveTab => {
      let is_admin = current_is_admin(model)
      let next_model = match model.active_tab {
        TabDashboard =>
          { ..model, loading_dashboard: true, dashboard_error: "" }
        TabKeys => { ..model, loading_keys: true, keys_error: "" }
        TabCreds => { ..model, loading_creds: true, creds_error: "" }
        TabAdmin =>
          {
            ..model,
            loading_users: true,
            loading_settings: true,
            users_error: "",
            settings_error: "",
          }
      }
      (next_model, refresh_tab_cmds(model.active_tab, is_admin, emit))
    }
    // Dashboard
    OverviewLoaded(ApiOk(stats)) =>
      (
        {
          ..model,
          overview: stats,
          loading_dashboard: false,
          dashboard_error: "",
        },
        @cmd.none,
      )
    OverviewLoaded(ApiUnauthorized(err)) => handle_session_expired(model, err)
    OverviewLoaded(ApiErr(_, err)) =>
      ({ ..model, loading_dashboard: false, dashboard_error: err }, @cmd.none)
    EventsLoaded(ApiOk(evts)) =>
      ({ ..model, events: evts, loading_dashboard: false }, @cmd.none)
    EventsLoaded(ApiUnauthorized(err)) => handle_session_expired(model, err)
    EventsLoaded(ApiErr(_, err)) =>
      ({ ..model, loading_dashboard: false, dashboard_error: err }, @cmd.none)
    SetEventFilter(f) => ({ ..model, event_filter: f }, @cmd.none)
    // Keys
    KeysLoaded(ApiOk(keys)) =>
      ({ ..model, keys, loading_keys: false, keys_error: "" }, @cmd.none)
    KeysLoaded(ApiUnauthorized(err)) => handle_session_expired(model, err)
    KeysLoaded(ApiErr(_, err)) =>
      ({ ..model, loading_keys: false, keys_error: err }, @cmd.none)
    SetKeyFilter(f) => ({ ..model, key_filter: f }, @cmd.none)
    SetKeyFormKind(kind) =>
      (
        {
          ..model,
          key_form: { ..model.key_form, kind, error: "" },
        },
        @cmd.none,
      )
    SetKeyFormName(name) =>
      (
        { ..model, key_form: { ..model.key_form, name, error: "" } },
        @cmd.none,
      )
    SetKeyFormSlug(slug) =>
      (
        {
          ..model,
          key_form: {
            ..model.key_form,
            subdomain_slug: slug.to_lower(),
            error: "",
          },
        },
        @cmd.none,
      )
    SetKeyFormTtl(ttl) =>
      (
        { ..model, key_form: { ..model.key_form, ttl_preset: ttl, error: "" } },
        @cmd.none,
      )
    SetKeyFormQuota(q) =>
      (
        { ..model, key_form: { ..model.key_form, quota_preset: q, error: "" } },
        @cmd.none,
      )
    SetKeyFormCustomQuota(v) =>
      (
        {
          ..model,
          key_form: {
            ..model.key_form,
            quota_preset: Custom,
            custom_quota_gib: v,
            error: "",
          },
        },
        @cmd.none,
      )
    SubmitCreateKey => {
      let f = model.key_form
      if f.submitting {
        return (model, @cmd.none)
      }
      let name = f.name.trim().to_owned()
      if name.is_empty() {
        return (
          { ..model, key_form: { ..f, error: "请填写凭证名称" } },
          @cmd.none,
        )
      }
      let slug_opt : String? = if f.kind == "mirror" ||
        f.kind == "passthrough" {
        let s = f.subdomain_slug.trim().to_owned().to_lower()
        if !s.is_empty() && !is_valid_slug_input(s) {
          return (
            {
              ..model,
              key_form: {
                ..f,
                error: "子域标识需为 2-32 位小写字母、数字或连字符，且不能以连字符开头或结尾",
              },
            },
            @cmd.none,
          )
        }
        if s.is_empty() { None } else { Some(s) }
      } else {
        None
      }
      let quota_bytes = match
        preset_quota_bytes(f.quota_preset, f.custom_quota_gib) {
        Ok(q) => q
        Err(err) =>
          return ({ ..model, key_form: { ..f, error: err } }, @cmd.none)
      }
      let ttl_seconds = preset_ttl_seconds(f.ttl_preset)
      let payload = encode_create_key_payload(
        kind=f.kind,
        name~,
        subdomain_slug=slug_opt,
        expires_in_seconds=ttl_seconds,
        quota_bytes~,
      )
      (
        { ..model, key_form: { ..f, submitting: true, error: "" } },
        api_create_key(current_csrf(model), payload, res => emit(KeyCreated(res))),
      )
    }
    KeyCreated(ApiOk(created)) => {
      let next_keys = upsert_key(model.keys, created.key)
      let next_model = {
        ..model,
        keys: next_keys,
        key_form: {
          ..initial_key_form(),
          kind: model.key_form.kind,
          ttl_preset: model.key_form.ttl_preset,
          quota_preset: model.key_form.quota_preset,
        },
        secret_modal: Some({
          key: created.key,
          login_secret: created.login_secret,
          is_fresh_create: true,
        }),
      }
      let (m2, toast_cmd) = push_toast(
        next_model,
        ToastSuccess,
        "凭证「\{created.key.name}」已创建",
        emit,
      )
      (m2, @cmd.batch([@dialog.show(secret_dialog_id, modal=true), toast_cmd]))
    }
    KeyCreated(ApiUnauthorized(err)) => handle_session_expired(model, err)
    KeyCreated(ApiErr(_, err)) =>
      (
        {
          ..model,
          key_form: { ..model.key_form, submitting: false, error: err },
        },
        @cmd.none,
      )
    ToggleKeyEnabled(key) => {
      let payload = encode_patch_key_enabled_payload(!key.enabled)
      (
        { ..model, key_action_busy_id: Some(key.id) },
        api_patch_key(current_csrf(model), key.id, payload, res => emit(KeyPatched(res))),
      )
    }
    StartEditKeyQuota(key) => {
      let current_q = if current_is_admin(model) {
        key.admin_quota_bytes
      } else {
        key.user_quota_bytes
      }
      (
        {
          ..model,
          editing_key_quota_id: Some(key.id),
          editing_key_quota_gib: bytes_to_gib_input(current_q),
        },
        @cmd.none,
      )
    }
    CancelEditKeyQuota =>
      (
        { ..model, editing_key_quota_id: None, editing_key_quota_gib: "" },
        @cmd.none,
      )
    SetEditKeyQuotaInput(v) =>
      ({ ..model, editing_key_quota_gib: v }, @cmd.none)
    SubmitEditKeyQuota(key) => {
      let parsed = match parse_gib_to_bytes(model.editing_key_quota_gib) {
        Ok(q) => q
        Err(err) => return push_toast(model, ToastError, err, emit)
      }
      let payload = encode_patch_key_quota_payload(
        current_is_admin(model),
        parsed,
      )
      (
        { ..model, key_action_busy_id: Some(key.id) },
        api_patch_key(current_csrf(model), key.id, payload, res => emit(KeyPatched(res))),
      )
    }
    KeyPatched(ApiOk(updated)) => {
      let next_model = {
        ..model,
        keys: upsert_key(model.keys, updated),
        key_action_busy_id: None,
        editing_key_quota_id: None,
        editing_key_quota_gib: "",
      }
      let status_txt = if updated.enabled { "已启用" } else { "已禁用" }
      push_toast(
        next_model,
        ToastSuccess,
        "凭证「\{updated.name}」已更新（\{status_txt}）",
        emit,
      )
    }
    KeyPatched(ApiUnauthorized(err)) => handle_session_expired(model, err)
    KeyPatched(ApiErr(_, err)) =>
      push_toast(
        { ..model, key_action_busy_id: None },
        ToastError,
        "更新凭证失败：\{err}",
        emit,
      )
    OpenKeyCommandsModal(key) =>
      (
        {
          ..model,
          secret_modal: Some({
            key,
            login_secret: None,
            is_fresh_create: false,
          }),
        },
        @dialog.show(secret_dialog_id, modal=true),
      )
    RequestDeleteKey(key) =>
      (
        {
          ..model,
          confirm_modal: Some(ConfirmDeleteKey(key.id, key.name)),
          confirm_busy: false,
        },
        @dialog.show(confirm_dialog_id, modal=true),
      )
    KeyDeleted(key_id, ApiOk(_)) => {
      let next_model = {
        ..model,
        keys: remove_key_by_id(model.keys, key_id),
        confirm_modal: None,
        confirm_busy: false,
      }
      let (m2, toast_cmd) = push_toast(
        next_model,
        ToastSuccess,
        "凭证已撤销删除",
        emit,
      )
      (m2, @cmd.batch([@dialog.close(confirm_dialog_id), toast_cmd]))
    }
    KeyDeleted(_, ApiUnauthorized(err)) => handle_session_expired(model, err)
    KeyDeleted(_, ApiErr(_, err)) => {
      let (m2, toast_cmd) = push_toast(
        { ..model, confirm_busy: false },
        ToastError,
        "删除凭证失败：\{err}",
        emit,
      )
      (m2, toast_cmd)
    }
    // Upstream Creds
    CredsLoaded(ApiOk(creds)) =>
      (
        sync_share_form_defaults({
          ..model,
          creds,
          loading_creds: false,
          creds_error: "",
        }),
        @cmd.none,
      )
    CredsLoaded(ApiUnauthorized(err)) => handle_session_expired(model, err)
    CredsLoaded(ApiErr(_, err)) =>
      ({ ..model, loading_creds: false, creds_error: err }, @cmd.none)
    SetCredFormName(name) =>
      (
        { ..model, cred_form: { ..model.cred_form, name, error: "" } },
        @cmd.none,
      )
    SetCredFormRegistry(registry) =>
      (
        {
          ..model,
          cred_form: {
            ..model.cred_form,
            registry: registry.to_lower(),
            error: "",
          },
        },
        @cmd.none,
      )
    SetCredFormRepoPrefix(repo_prefix) =>
      (
        {
          ..model,
          cred_form: { ..model.cred_form, repo_prefix, error: "" },
        },
        @cmd.none,
      )
    SetCredFormUsername(upstream_username) =>
      (
        {
          ..model,
          cred_form: { ..model.cred_form, upstream_username, error: "" },
        },
        @cmd.none,
      )
    SetCredFormPassword(password) =>
      (
        {
          ..model,
          cred_form: { ..model.cred_form, password, error: "" },
        },
        @cmd.none,
      )
    ToggleCredPasswordVisible =>
      (
        {
          ..model,
          cred_form: {
            ..model.cred_form,
            show_password: !model.cred_form.show_password,
          },
        },
        @cmd.none,
      )
    SubmitCreateCred => {
      let f = model.cred_form
      if f.submitting {
        return (model, @cmd.none)
      }
      let name = f.name.trim().to_owned()
      let registry = {
        let r = f.registry.trim().to_owned().to_lower()
        if r.is_empty() { "ghcr.io" } else { r }
      }
      let upstream_username = f.upstream_username.trim().to_owned()
      let password = f.password.trim().to_owned()
      let repo_prefix = f.repo_prefix.trim().to_owned()
      if name.is_empty() {
        return (
          { ..model, cred_form: { ..f, error: "请填写凭证名称" } },
          @cmd.none,
        )
      }
      if upstream_username.is_empty() {
        return (
          { ..model, cred_form: { ..f, error: "请填写 GitHub 用户名" } },
          @cmd.none,
        )
      }
      if password.is_empty() {
        return (
          {
            ..model,
            cred_form: {
              ..f,
              error: "请填写具备 read:packages 权限的 Classic PAT",
            },
          },
          @cmd.none,
        )
      }
      let payload = encode_create_cred_payload(
        name~,
        registry~,
        repo_prefix~,
        upstream_username~,
        password~,
      )
      (
        { ..model, cred_form: { ..f, submitting: true, error: "" } },
        api_create_upstream_cred(current_csrf(model), payload, res => emit(CredCreated(res))),
      )
    }
    CredCreated(ApiOk(cred)) => {
      let next_creds : Array[UpstreamCred] = [cred]
      for c in model.creds {
        if c.id != cred.id {
          next_creds.push(c)
        }
      }
      let m1 = sync_share_form_defaults({
        ..model,
        creds: next_creds,
        cred_form: initial_cred_form(),
      })
      push_toast(m1, ToastSuccess, "私有仓库 Key「\{cred.name}」已加密保存", emit)
    }
    CredCreated(ApiUnauthorized(err)) => handle_session_expired(model, err)
    CredCreated(ApiErr(_, err)) =>
      (
        {
          ..model,
          cred_form: { ..model.cred_form, submitting: false, error: err },
        },
        @cmd.none,
      )
    TestCred(cred_id) =>
      (
        { ..model, testing_cred_id: Some(cred_id) },
        api_test_upstream_cred(current_csrf(model), cred_id, res => emit(CredTested(cred_id, res))),
      )
    CredTested(cred_id, ApiOk(result)) => {
      let next_map : Map[Int64, TestCredResult] = Map([])
      model.cred_test_results.each(fn(k, v) { next_map[k] = v })
      next_map[cred_id] = result
      let next_model = {
        ..model,
        testing_cred_id: None,
        cred_test_results: next_map,
      }
      if result.ok {
        push_toast(
          next_model,
          ToastSuccess,
          "连通性测试通过 (HTTP \{result.status_code})",
          emit,
        )
      } else {
        push_toast(
          next_model,
          ToastError,
          "连通性测试失败 (HTTP \{result.status_code})：\{result.message}",
          emit,
        )
      }
    }
    CredTested(_, ApiUnauthorized(err)) => handle_session_expired(model, err)
    CredTested(cred_id, ApiErr(status, err)) => {
      let next_map : Map[Int64, TestCredResult] = Map([])
      model.cred_test_results.each(fn(k, v) { next_map[k] = v })
      next_map[cred_id] = { ok: false, status_code: status, message: err }
      push_toast(
        { ..model, testing_cred_id: None, cred_test_results: next_map },
        ToastError,
        "连通性测试失败：\{err}",
        emit,
      )
    }
    RequestDeleteCred(cred) =>
      (
        {
          ..model,
          confirm_modal: Some(ConfirmDeleteCred(cred.id, cred.name)),
          confirm_busy: false,
        },
        @dialog.show(confirm_dialog_id, modal=true),
      )
    CredDeleted(cred_id, ApiOk(_)) => {
      let next_creds = remove_cred_by_id(model.creds, cred_id)
      let next_share_cred = if model.share_form.cred_id_str ==
        cred_id.to_string() {
        ""
      } else {
        model.share_form.cred_id_str
      }
      let next_model = sync_share_form_defaults({
        ..model,
        creds: next_creds,
        share_form: { ..model.share_form, cred_id_str: next_share_cred },
        confirm_modal: None,
        confirm_busy: false,
      })
      let (m2, toast_cmd) = push_toast(
        next_model,
        ToastSuccess,
        "私有仓库 Key 已撤销，关联的私仓分享凭证已失效",
        emit,
      )
      (m2, @cmd.batch([@dialog.close(confirm_dialog_id), toast_cmd]))
    }
    CredDeleted(_, ApiUnauthorized(err)) => handle_session_expired(model, err)
    CredDeleted(_, ApiErr(_, err)) =>
      push_toast(
        { ..model, confirm_busy: false },
        ToastError,
        "撤销失败：\{err}",
        emit,
      )
    // Admin: Share Wizard
    SetShareCredId(v) =>
      (
        { ..model, share_form: { ..model.share_form, cred_id_str: v, error: "" } },
        @cmd.none,
      )
    SetShareRegistry(v) =>
      (
        {
          ..model,
          share_form: {
            ..model.share_form,
            share_registry: v.to_lower(),
            error: "",
          },
        },
        @cmd.none,
      )
    SetShareRepository(v) =>
      (
        {
          ..model,
          share_form: { ..model.share_form, share_repository: v, error: "" },
        },
        @cmd.none,
      )
    SetShareRecipientUserId(v) =>
      (
        {
          ..model,
          share_form: {
            ..model.share_form,
            recipient_user_id_str: v,
            error: "",
          },
        },
        @cmd.none,
      )
    SetShareName(v) =>
      (
        { ..model, share_form: { ..model.share_form, name: v, error: "" } },
        @cmd.none,
      )
    SetShareTtl(ttl) =>
      (
        {
          ..model,
          share_form: { ..model.share_form, ttl_preset: ttl, error: "" },
        },
        @cmd.none,
      )
    SetShareQuota(q) =>
      (
        {
          ..model,
          share_form: { ..model.share_form, quota_preset: q, error: "" },
        },
        @cmd.none,
      )
    SetShareCustomQuota(v) =>
      (
        {
          ..model,
          share_form: {
            ..model.share_form,
            quota_preset: Custom,
            custom_quota_gib: v,
            error: "",
          },
        },
        @cmd.none,
      )
    SubmitShareWizard => {
      let sf = model.share_form
      if sf.submitting {
        return (model, @cmd.none)
      }
      let cred_id = match parse_i64_str(sf.cred_id_str) {
        Some(id) if id > 0L => id
        _ =>
          return (
            {
              ..model,
              share_form: {
                ..sf,
                error: "请先选择管理员已配置的 GHCR 私有仓库 PAT",
              },
            },
            @cmd.none,
          )
      }
      let recipient_uid = match parse_i64_str(sf.recipient_user_id_str) {
        Some(id) if id > 0L => id
        _ =>
          return (
            { ..model, share_form: { ..sf, error: "请选择接收该分享凭证的成员" } },
            @cmd.none,
          )
      }
      let reg = {
        let r = sf.share_registry.trim().to_owned().to_lower()
        if r.is_empty() { "ghcr.io" } else { r }
      }
      let repo = sf.share_repository.trim().to_owned()
      if repo.is_empty() || repo == "*" || !repo.contains_char('/') {
        return (
          {
            ..model,
            share_form: {
              ..sf,
              error: "请输入授权仓库范围（例如 gameomen/* 或 gameomen/app1,gameomen/app2，禁止填 *）",
            },
          },
          @cmd.none,
        )
      }
      let name = {
        let trimmed = sf.name.trim().to_owned()
        if trimmed.is_empty() { "share:\{repo}" } else { trimmed }
      }
      let quota_bytes = match
        preset_quota_bytes(sf.quota_preset, sf.custom_quota_gib) {
        Ok(q) => q
        Err(err) =>
          return ({ ..model, share_form: { ..sf, error: err } }, @cmd.none)
      }
      let payload = encode_create_key_payload(
        kind="share",
        name~,
        user_id=Some(recipient_uid),
        expires_in_seconds=preset_ttl_seconds(sf.ttl_preset),
        quota_bytes~,
        bound_upstream_cred_id=Some(cred_id),
        share_registry=Some(reg),
        share_repository=Some(repo),
      )
      (
        { ..model, share_form: { ..sf, submitting: true, error: "" } },
        api_create_key(current_csrf(model), payload, res => emit(ShareKeyCreated(res))),
      )
    }
    ShareKeyCreated(ApiOk(created)) => {
      let next_keys = upsert_key(model.keys, created.key)
      let next_model = {
        ..model,
        keys: next_keys,
        share_form: {
          ..model.share_form,
          share_repository: "",
          name: "",
          submitting: false,
          error: "",
        },
        secret_modal: Some({
          key: created.key,
          login_secret: created.login_secret,
          is_fresh_create: true,
        }),
      }
      let (m2, toast_cmd) = push_toast(
        next_model,
        ToastSuccess,
        "单仓库分享凭证「\{created.key.name}」已签发",
        emit,
      )
      (m2, @cmd.batch([@dialog.show(secret_dialog_id, modal=true), toast_cmd]))
    }
    ShareKeyCreated(ApiUnauthorized(err)) => handle_session_expired(model, err)
    ShareKeyCreated(ApiErr(_, err)) =>
      (
        {
          ..model,
          share_form: { ..model.share_form, submitting: false, error: err },
        },
        @cmd.none,
      )
    // Member credential grants
    GrantsLoaded(ApiOk(grants)) =>
      ({ ..model, grants, loading_grants: false, grants_error: "" }, @cmd.none)
    GrantsLoaded(ApiUnauthorized(err)) => handle_session_expired(model, err)
    GrantsLoaded(ApiErr(_, err)) =>
      ({ ..model, loading_grants: false, grants_error: err }, @cmd.none)
    SetGrantCredId(v) =>
      (
        { ..model, grant_form: { ..model.grant_form, cred_id_str: v, error: "" } },
        @cmd.none,
      )
    SetGrantGranteeUserId(v) =>
      (
        {
          ..model,
          grant_form: {
            ..model.grant_form,
            grantee_user_id_str: v,
            error: "",
          },
        },
        @cmd.none,
      )
    SetGrantRegistry(v) =>
      (
        { ..model, grant_form: { ..model.grant_form, registry: v, error: "" } },
        @cmd.none,
      )
    SetGrantRepoScope(v) =>
      (
        {
          ..model,
          grant_form: { ..model.grant_form, repo_scope: v, error: "" },
        },
        @cmd.none,
      )
    SetGrantTtl(ttl) =>
      (
        {
          ..model,
          grant_form: { ..model.grant_form, ttl_preset: ttl, error: "" },
        },
        @cmd.none,
      )
    SubmitCreateGrant => {
      let gf = model.grant_form
      if gf.submitting {
        return (model, @cmd.none)
      }
      let cred_id = match parse_i64_str(gf.cred_id_str) {
        Some(id) if id > 0L => id
        _ =>
          return (
            {
              ..model,
              grant_form: {
                ..gf,
                error: "请先选择管理员已配置的 GHCR 私有仓库 PAT",
              },
            },
            @cmd.none,
          )
      }
      let grantee_uid = match parse_i64_str(gf.grantee_user_id_str) {
        Some(id) if id > 0L => id
        _ =>
          return (
            { ..model, grant_form: { ..gf, error: "请选择要授权的成员" } },
            @cmd.none,
          )
      }
      let reg = {
        let r = gf.registry.trim().to_owned().to_lower()
        if r.is_empty() { "ghcr.io" } else { r }
      }
      let scope = gf.repo_scope.trim().to_owned()
      if scope.is_empty() || scope == "*" || !scope.contains_char('/') {
        return (
          {
            ..model,
            grant_form: {
              ..gf,
              error: "请输入授权范围（例如 gameomen/* 或 gameomen/server,gameomen/agent，禁止单独填 *）",
            },
          },
          @cmd.none,
        )
      }
      let payload = encode_create_cred_grant_payload(
        upstream_cred_id=cred_id,
        grantee_user_id=grantee_uid,
        registry=reg,
        repo_scope=scope,
        expires_in_seconds=preset_ttl_seconds(gf.ttl_preset),
      )
      (
        { ..model, grant_form: { ..gf, submitting: true, error: "" } },
        api_create_cred_grant(
          current_csrf(model),
          payload,
          res => emit(GrantCreated(res)),
        ),
      )
    }
    GrantCreated(ApiOk(grant)) => {
      let next_grants : Array[CredGrant] = [grant]
      for g in model.grants {
        if g.id != grant.id {
          next_grants.push(g)
        }
      }
      let m1 = {
        ..model,
        grants: next_grants,
        grant_form: {
          ..model.grant_form,
          repo_scope: "",
          submitting: false,
          error: "",
        },
      }
      push_toast(
        m1,
        ToastSuccess,
        "已授予成员「\{grant.grantee_username}」拉取 \{grant.registry}/\{grant.repo_scope} 权限",
        emit,
      )
    }
    GrantCreated(ApiUnauthorized(err)) => handle_session_expired(model, err)
    GrantCreated(ApiErr(_, err)) =>
      (
        {
          ..model,
          grant_form: { ..model.grant_form, submitting: false, error: err },
        },
        @cmd.none,
      )
    ToggleGrantEnabled(grant) =>
      (
        { ..model, grant_action_busy_id: Some(grant.id) },
        api_patch_cred_grant(
          current_csrf(model),
          grant.id,
          !grant.enabled,
          res => emit(GrantToggled(grant.id, res)),
        ),
      )
    GrantToggled(_, ApiOk(updated)) => {
      let next : Array[CredGrant] = []
      for g in model.grants {
        if g.id == updated.id {
          next.push(updated)
        } else {
          next.push(g)
        }
      }
      let m1 = { ..model, grants: next, grant_action_busy_id: None }
      push_toast(
        m1,
        ToastSuccess,
        if updated.enabled {
          "已恢复「\{updated.grantee_username}」的私仓授权"
        } else {
          "已暂停「\{updated.grantee_username}」的私仓授权（旧 Token 即时失效）"
        },
        emit,
      )
    }
    GrantToggled(_, ApiUnauthorized(err)) => handle_session_expired(model, err)
    GrantToggled(_, ApiErr(_, err)) => {
      let m1 = { ..model, grant_action_busy_id: None }
      push_toast(m1, ToastError, err, emit)
    }
    DeleteGrant(gid) =>
      (
        { ..model, grant_action_busy_id: Some(gid) },
        api_delete_cred_grant(
          current_csrf(model),
          gid,
          res => emit(GrantDeleted(gid, res)),
        ),
      )
    GrantDeleted(gid, ApiOk(_)) => {
      let next : Array[CredGrant] = []
      for g in model.grants {
        if g.id != gid {
          next.push(g)
        }
      }
      let m1 = { ..model, grants: next, grant_action_busy_id: None }
      push_toast(m1, ToastSuccess, "已撤销该成员私仓授权", emit)
    }
    GrantDeleted(_, ApiUnauthorized(err)) => handle_session_expired(model, err)
    GrantDeleted(_, ApiErr(_, err)) => {
      let m1 = { ..model, grant_action_busy_id: None }
      push_toast(m1, ToastError, err, emit)
    }
    // Admin: Users
    UsersLoaded(ApiOk(users)) =>
      (
        sync_share_form_defaults({
          ..model,
          users,
          loading_users: false,
          users_error: "",
        }),
        @cmd.none,
      )
    UsersLoaded(ApiUnauthorized(err)) => handle_session_expired(model, err)
    UsersLoaded(ApiErr(_, err)) =>
      ({ ..model, loading_users: false, users_error: err }, @cmd.none)
    SetUserFormUsername(v) =>
      (
        { ..model, user_form: { ..model.user_form, username: v, error: "" } },
        @cmd.none,
      )
    SetUserFormPassword(v) =>
      (
        { ..model, user_form: { ..model.user_form, password: v, error: "" } },
        @cmd.none,
      )
    SetUserFormRole(v) =>
      (
        { ..model, user_form: { ..model.user_form, role: v, error: "" } },
        @cmd.none,
      )
    SetUserFormMonthlyQuota(v) =>
      (
        {
          ..model,
          user_form: { ..model.user_form, monthly_quota_gib: v, error: "" },
        },
        @cmd.none,
      )
    SetUserFormTotalQuota(v) =>
      (
        {
          ..model,
          user_form: { ..model.user_form, total_quota_gib: v, error: "" },
        },
        @cmd.none,
      )
    SubmitCreateUser => {
      let uf = model.user_form
      if uf.submitting {
        return (model, @cmd.none)
      }
      let username = uf.username.trim().to_owned()
      let password = uf.password
      if username.is_empty() {
        return (
          { ..model, user_form: { ..uf, error: "请输入新用户名" } },
          @cmd.none,
        )
      }
      if password.length() < 6 {
        return (
          { ..model, user_form: { ..uf, error: "初始密码长度至少 6 位" } },
          @cmd.none,
        )
      }
      let mq = match parse_gib_to_bytes(uf.monthly_quota_gib) {
        Ok(q) => q
        Err(err) =>
          return ({ ..model, user_form: { ..uf, error: err } }, @cmd.none)
      }
      let tq = match parse_gib_to_bytes(uf.total_quota_gib) {
        Ok(q) => q
        Err(err) =>
          return ({ ..model, user_form: { ..uf, error: err } }, @cmd.none)
      }
      let payload = encode_create_user_payload(
        username~,
        password~,
        role=uf.role,
        monthly_quota_bytes=mq,
        total_quota_bytes=tq,
      )
      (
        { ..model, user_form: { ..uf, submitting: true, error: "" } },
        api_create_user(current_csrf(model), payload, res => emit(UserCreated(res))),
      )
    }
    UserCreated(ApiOk(user)) => {
      let m1 = sync_share_form_defaults({
        ..model,
        users: upsert_user(model.users, user),
        user_form: initial_user_form(),
      })
      push_toast(m1, ToastSuccess, "用户「\{user.username}」已创建", emit)
    }
    UserCreated(ApiUnauthorized(err)) => handle_session_expired(model, err)
    UserCreated(ApiErr(_, err)) =>
      (
        {
          ..model,
          user_form: { ..model.user_form, submitting: false, error: err },
        },
        @cmd.none,
      )
    StartEditUser(user) =>
      (
        {
          ..model,
          editing_user: Some({
            user_id: user.id,
            username: user.username,
            enabled: user.enabled,
            monthly_quota_gib: bytes_to_gib_input(user.monthly_quota_bytes),
            total_quota_gib: bytes_to_gib_input(user.total_quota_bytes),
            new_password: "",
            submitting: false,
            error: "",
          }),
        },
        @cmd.none,
      )
    CancelEditUser => ({ ..model, editing_user: None }, @cmd.none)
    SetEditUserEnabled(v) =>
      match model.editing_user {
        Some(eu) =>
          ({ ..model, editing_user: Some({ ..eu, enabled: v, error: "" }) }, @cmd.none)
        None => (model, @cmd.none)
      }
    SetEditUserMonthlyQuota(v) =>
      match model.editing_user {
        Some(eu) =>
          (
            {
              ..model,
              editing_user: Some({ ..eu, monthly_quota_gib: v, error: "" }),
            },
            @cmd.none,
          )
        None => (model, @cmd.none)
      }
    SetEditUserTotalQuota(v) =>
      match model.editing_user {
        Some(eu) =>
          (
            {
              ..model,
              editing_user: Some({ ..eu, total_quota_gib: v, error: "" }),
            },
            @cmd.none,
          )
        None => (model, @cmd.none)
      }
    SetEditUserPassword(v) =>
      match model.editing_user {
        Some(eu) =>
          (
            {
              ..model,
              editing_user: Some({ ..eu, new_password: v, error: "" }),
            },
            @cmd.none,
          )
        None => (model, @cmd.none)
      }
    SubmitEditUser =>
      match model.editing_user {
        None => (model, @cmd.none)
        Some(eu) => {
          if eu.submitting {
            return (model, @cmd.none)
          }
          let mq = match parse_gib_to_bytes(eu.monthly_quota_gib) {
            Ok(q) => q
            Err(err) =>
              return (
                { ..model, editing_user: Some({ ..eu, error: err }) },
                @cmd.none,
              )
          }
          let tq = match parse_gib_to_bytes(eu.total_quota_gib) {
            Ok(q) => q
            Err(err) =>
              return (
                { ..model, editing_user: Some({ ..eu, error: err }) },
                @cmd.none,
              )
          }
          if !eu.new_password.is_empty() && eu.new_password.length() < 6 {
            return (
              {
                ..model,
                editing_user: Some({
                  ..eu,
                  error: "重置密码长度至少 6 位（留空则不修改）",
                }),
              },
              @cmd.none,
            )
          }
          let pw_opt : String? = if eu.new_password.is_empty() {
            None
          } else {
            Some(eu.new_password)
          }
          let payload = encode_patch_user_payload(
            enabled=Some(eu.enabled),
            update_monthly_quota=true,
            monthly_quota_bytes=mq,
            update_total_quota=true,
            total_quota_bytes=tq,
            password=pw_opt,
          )
          (
            { ..model, editing_user: Some({ ..eu, submitting: true, error: "" }) },
            api_patch_user(current_csrf(model), eu.user_id, payload, res => emit(UserPatched(res))),
          )
        }
      }
    ToggleUserEnabledQuick(user) => {
      let payload = encode_patch_user_payload(enabled=Some(!user.enabled))
      (
        model,
        api_patch_user(current_csrf(model), user.id, payload, res => emit(UserPatched(res))),
      )
    }
    UserPatched(ApiOk(updated)) => {
      let next_model = {
        ..model,
        users: upsert_user(model.users, updated),
        editing_user: None,
      }
      push_toast(
        next_model,
        ToastSuccess,
        "用户「\{updated.username}」配置已更新",
        emit,
      )
    }
    UserPatched(ApiUnauthorized(err)) => handle_session_expired(model, err)
    UserPatched(ApiErr(_, err)) =>
      match model.editing_user {
        Some(eu) =>
          (
            {
              ..model,
              editing_user: Some({ ..eu, submitting: false, error: err }),
            },
            @cmd.none,
          )
        None => push_toast(model, ToastError, "更新用户失败：\{err}", emit)
      }
    RequestDeleteUser(user) =>
      (
        {
          ..model,
          confirm_modal: Some(ConfirmDeleteUser(user.id, user.username)),
          confirm_busy: false,
        },
        @dialog.show(confirm_dialog_id, modal=true),
      )
    UserDeleted(user_id, ApiOk(_)) => {
      let updated_users : Array[UserInfo] = []
      for u in model.users {
        if u.id == user_id {
          updated_users.push({ ..u, enabled: false })
        } else {
          updated_users.push(u)
        }
      }
      let next_model = {
        ..model,
        users: updated_users,
        confirm_modal: None,
        confirm_busy: false,
      }
      let (m2, toast_cmd) = push_toast(
        next_model,
        ToastSuccess,
        "用户已软注销，其拉取凭证已同步撤销",
        emit,
      )
      (
        m2,
        @cmd.batch([
          @dialog.close(confirm_dialog_id),
          toast_cmd,
          api_get_users(res => emit(UsersLoaded(res))),
          api_get_keys(res => emit(KeysLoaded(res))),
        ]),
      )
    }
    UserDeleted(_, ApiUnauthorized(err)) => handle_session_expired(model, err)
    UserDeleted(_, ApiErr(_, err)) =>
      push_toast(
        { ..model, confirm_busy: false },
        ToastError,
        "软注销用户失败：\{err}",
        emit,
      )
    // Admin: Settings
    SettingsLoaded(ApiOk(info)) =>
      (
        {
          ..model,
          settings: info,
          settings_extra_input: info.extra_registries.join("\n"),
          loading_settings: false,
          settings_error: "",
        },
        @cmd.none,
      )
    SettingsLoaded(ApiUnauthorized(err)) => handle_session_expired(model, err)
    SettingsLoaded(ApiErr(_, err)) =>
      ({ ..model, loading_settings: false, settings_error: err }, @cmd.none)
    SetSettingsExtraInput(v) =>
      ({ ..model, settings_extra_input: v, settings_error: "" }, @cmd.none)
    SubmitSaveSettings => {
      if model.saving_settings {
        return (model, @cmd.none)
      }
      let regs = parse_extra_registries_input(model.settings_extra_input)
      let payload = encode_put_settings_payload(
        regs,
        as_string=model.settings.extra_registries_as_string,
      )
      (
        { ..model, saving_settings: true, settings_error: "" },
        api_put_settings(current_csrf(model), payload, res => emit(SettingsSaved(res))),
      )
    }
    SettingsSaved(ApiOk(_)) => {
      let regs = parse_extra_registries_input(model.settings_extra_input)
      let next_settings = { ..model.settings, extra_registries: regs }
      let next_model = {
        ..model,
        settings: next_settings,
        settings_extra_input: regs.join("\n"),
        saving_settings: false,
        settings_error: "",
      }
      push_toast(next_model, ToastSuccess, "系统上游白名单配置已保存", emit)
    }
    SettingsSaved(ApiUnauthorized(err)) => handle_session_expired(model, err)
    SettingsSaved(ApiErr(_, err)) =>
      ({ ..model, saving_settings: false, settings_error: err }, @cmd.none)
    // Password Change
    OpenPasswordModal =>
      (
        {
          ..model,
          password_modal_open: true,
          password_form: initial_password_form(),
        },
        @dialog.show(password_dialog_id, modal=true),
      )
    ClosePasswordModal(_) =>
      ({ ..model, password_modal_open: false }, @cmd.none)
    DismissPasswordModal =>
      (
        { ..model, password_modal_open: false },
        @dialog.close(password_dialog_id),
      )
    SetCurrentPasswordInput(v) =>
      (
        {
          ..model,
          password_form: {
            ..model.password_form,
            current_password: v,
            error: "",
            success: "",
          },
        },
        @cmd.none,
      )
    SetNewPasswordInput(v) =>
      (
        {
          ..model,
          password_form: {
            ..model.password_form,
            new_password: v,
            error: "",
            success: "",
          },
        },
        @cmd.none,
      )
    SetConfirmPasswordInput(v) =>
      (
        {
          ..model,
          password_form: {
            ..model.password_form,
            confirm_password: v,
            error: "",
            success: "",
          },
        },
        @cmd.none,
      )
    SubmitChangePassword => {
      let pf = model.password_form
      if pf.submitting {
        return (model, @cmd.none)
      }
      if pf.current_password.is_empty() {
        return (
          { ..model, password_form: { ..pf, error: "请输入当前密码" } },
          @cmd.none,
        )
      }
      if pf.new_password.length() < 6 {
        return (
          { ..model, password_form: { ..pf, error: "新密码长度至少 6 位" } },
          @cmd.none,
        )
      }
      if pf.new_password != pf.confirm_password {
        return (
          { ..model, password_form: { ..pf, error: "两次输入的新密码不一致" } },
          @cmd.none,
        )
      }
      (
        {
          ..model,
          password_form: { ..pf, submitting: true, error: "", success: "" },
        },
        api_change_password(
          current_csrf(model),
          pf.current_password,
          pf.new_password,
          res => emit(PasswordChanged(res)),
        ),
      )
    }
    PasswordChanged(ApiOk(_)) => {
      let was_modal = model.password_modal_open
      let next_model = {
        ..model,
        password_modal_open: false,
        password_form: {
          ..initial_password_form(),
          success: "密码已更新，下次登录请使用新密码",
        },
      }
      let (m2, toast_cmd) = push_toast(
        next_model,
        ToastSuccess,
        "登录密码已更新",
        emit,
      )
      if was_modal {
        (m2, @cmd.batch([@dialog.close(password_dialog_id), toast_cmd]))
      } else {
        (m2, toast_cmd)
      }
    }
    PasswordChanged(ApiUnauthorized(err)) => handle_session_expired(model, err)
    PasswordChanged(ApiErr(_, err)) =>
      (
        {
          ..model,
          password_form: {
            ..model.password_form,
            submitting: false,
            error: err,
          },
        },
        @cmd.none,
      )
    // Modals, Clipboard & Toast
    CloseSecretModal(_) => ({ ..model, secret_modal: None }, @cmd.none)
    DismissSecretModal =>
      ({ ..model, secret_modal: None }, @dialog.close(secret_dialog_id))
    CloseConfirmModal(_) =>
      ({ ..model, confirm_modal: None, confirm_busy: false }, @cmd.none)
    DismissConfirmModal =>
      (
        { ..model, confirm_modal: None, confirm_busy: false },
        @dialog.close(confirm_dialog_id),
      )
    ConfirmProceed =>
      match model.confirm_modal {
        None => (model, @cmd.none)
        Some(target) => {
          if model.confirm_busy {
            return (model, @cmd.none)
          }
          let csrf = current_csrf(model)
          match target {
            ConfirmDeleteKey(id, _) =>
              (
                { ..model, confirm_busy: true },
                api_delete_key(csrf, id, res => emit(KeyDeleted(id, res))),
              )
            ConfirmDeleteCred(id, _) =>
              (
                { ..model, confirm_busy: true },
                api_delete_upstream_cred(csrf, id, res => emit(CredDeleted(id, res))),
              )
            ConfirmDeleteUser(id, _) =>
              (
                { ..model, confirm_busy: true },
                api_delete_user(csrf, id, res => emit(UserDeleted(id, res))),
              )
          }
        }
      }
    CopyText(label, content) =>
      (
        model,
        @clipboard.copy(
          Text(content),
          copied=emit(CopiedOk(label)),
          failed=err => emit(CopyFailed(err)),
        ),
      )
    CopiedOk(label) =>
      push_toast(model, ToastSuccess, "已复制\{label}到剪贴板", emit)
    CopyFailed(err) =>
      push_toast(model, ToastError, "复制失败，请手动选中复制：\{err}", emit)
    DismissToast(id) =>
      match model.toast {
        Some(t) if t.id == id => ({ ..model, toast: None }, @cmd.none)
        _ => (model, @cmd.none)
      }
  }
}

///|
fn view_toast(toast : ToastNotice?, emit : @cmd.Emit[Msg]) -> @html.Html {
  match toast {
    None => @html.nothing
    Some(t) => {
      let cls = match t.kind {
        ToastSuccess => "toast toast-success"
        ToastError => "toast toast-error"
        ToastInfo => "toast toast-info"
      }
      @html.div(
        class=cls,
        attrs=@html.Attrs::build().role("status").aria_live("polite"),
        [
          @html.span(class="toast-message", t.text),
          @html.button(
            type_="button",
            class="toast-close",
            on_click=emit(DismissToast(t.id)),
            attrs=@html.Attrs::build().aria_label("关闭通知"),
            "×",
          ),
        ],
      )
    }
  }
}

///|
fn view_confirm_dialog(
  target : ConfirmTarget?,
  busy : Bool,
  emit : @cmd.Emit[Msg],
) -> @html.Html {
  let content = match target {
    None => @html.nothing
    Some(t) => {
      let (title_text, body_text, danger_label) = match t {
        ConfirmDeleteKey(_, name) =>
          (
            "撤销并删除拉取凭证？",
            "确认撤销凭证「\{name}」？删除后使用该凭证或子域的 Docker 拉取将立即被拒绝，操作无法恢复。",
            "确认撤销凭证",
          )
        ConfirmDeleteCred(_, name) =>
          (
            "撤销私有仓库 Key？",
            "确认撤销私有仓库 Key「\{name}」？撤销后，所有绑定该凭证的受限私仓分享 Key（share）将立即失效，个人凭证也不再使用此 PAT 拉取私有镜像。",
            "确认撤销 Key",
          )
        ConfirmDeleteUser(_, username) =>
          (
            "软注销成员账号？",
            "确认软注销用户「\{username}」？该账号将被禁用，且其名下所有拉取凭证将同步失效。",
            "确认软注销",
          )
      }
      @html.div(class="dialog-surface", [
        @html.div(class="dialog-header", [
          @html.h1(id="confirm-dialog-title", class="dialog-title", title_text),
        ]),
        @html.p(class="dialog-body-text", body_text),
        @html.div(class="dialog-actions", [
          @html.button(
            type_="button",
            class="btn btn-secondary",
            autofocus=true,
            disabled=busy,
            on_click=emit(DismissConfirmModal),
            "取消",
          ),
          @html.button(
            type_="button",
            class="btn btn-danger",
            disabled=busy,
            on_click=emit(ConfirmProceed),
            if busy { "处理中…" } else { danger_label },
          ),
        ]),
      ])
    }
  }
  @html.dialog(
    id=confirm_dialog_id,
    class="modal-dialog modal-dialog-sm",
    closedby="any",
    on_close=emit.map(v => CloseConfirmModal(v)),
    attrs=@html.Attrs::build().aria_labelledby("confirm-dialog-title"),
    content,
  )
}

///|
fn view_password_dialog(
  form : PasswordChangeForm,
  open : Bool,
  emit : @cmd.Emit[Msg],
) -> @html.Html {
  let body = if !open {
    @html.nothing
  } else {
    @html.div(class="dialog-surface", [
      @html.div(class="dialog-header", [
        @html.h1(id="password-dialog-title", class="dialog-title", "修改登录密码"),
        @html.button(
          type_="button",
          class="btn-icon",
          on_click=emit(DismissPasswordModal),
          attrs=@html.Attrs::build().aria_label("关闭弹窗"),
          "×",
        ),
      ]),
      view_password_change_form(form, "modal", emit, show_cancel=true),
    ])
  }
  @html.dialog(
    id=password_dialog_id,
    class="modal-dialog modal-dialog-sm",
    closedby="any",
    on_close=emit.map(v => ClosePasswordModal(v)),
    attrs=@html.Attrs::build().aria_labelledby("password-dialog-title"),
    body,
  )
}

///|
fn view_header(
  model : Model,
  session : AuthSession,
  emit : @cmd.Emit[Msg],
) -> @html.Html {
  let is_admin = session.user.is_admin()
  let domain = current_base_domain(model)
  fn nav_btn(tab : ConsoleTab, label : String) -> @html.Html {
    let active = model.active_tab == tab
    let attrs = if active {
      @html.Attrs::build().aria_current("page")
    } else {
      @html.Attrs::build()
    }
    @html.button(
      type_="button",
      class=if active { "nav-item nav-item-active" } else { "nav-item" },
      on_click=emit(SelectTab(tab)),
      attrs~,
      label,
    )
  }

  let nav_items : Array[@html.Html] = [
    nav_btn(TabDashboard, "总览与流水"),
    nav_btn(TabKeys, "拉取凭证"),
    nav_btn(TabCreds, "私有仓库 Key"),
  ]
  if is_admin {
    nav_items.push(nav_btn(TabAdmin, "管理中心"))
  }

  @html.header(class="topbar", [
    @html.div(class="topbar-inner", [
      @html.div(class="brand-group", [
        @html.span(class="brand-mark", "redocker"),
        @html.span(class="brand-version", "v2"),
        if !domain.is_empty() {
          @html.span(class="brand-domain", domain)
        } else {
          @html.nothing
        },
      ]),
      @html.nav(
        class="console-nav",
        attrs=@html.Attrs::build().aria_label("控制台主导航"),
        nav_items,
      ),
      @html.div(class="topbar-actions", [
        @html.div(class="user-chip", [
          @html.span(class="user-chip-name", session.user.username),
          @html.span(
            class=if is_admin { "pill pill-admin" } else { "pill pill-neutral" },
            role_label(session.user.role),
          ),
        ]),
        @html.button(
          type_="button",
          class="btn btn-ghost btn-sm",
          on_click=emit(RefreshActiveTab),
          "刷新",
        ),
        @html.button(
          type_="button",
          class="btn btn-ghost btn-sm",
          on_click=emit(OpenPasswordModal),
          "改密",
        ),
        @html.button(
          type_="button",
          class="btn btn-ghost btn-sm",
          on_click=emit(ClickLogout),
          "退出",
        ),
      ]),
    ]),
  ])
}

///|
pub fn view(model : Model, emit : @cmd.Emit[Msg]) -> @html.Html {
  let base_domain = current_base_domain(model)
  match model.auth_state {
    Booting =>
      @html.main_(class="boot-shell", [
        @html.div(
          class="boot-splash",
          attrs=@html.Attrs::build().role("status").aria_live("polite"),
          [
            @html.div(
              class="boot-spinner",
              attrs=@html.Attrs::build().aria_hidden("true"),
              @html.nothing,
            ),
            @html.p(class="boot-text", "正在校验会话状态…"),
          ],
        ),
      ])
    LoggedOut =>
      @html.div(class="app-root", [
        view_login_page(model, emit),
        view_toast(model.toast, emit),
      ])
    Authenticated =>
      match model.session {
        None => view_login_page(model, emit)
        Some(session) => {
          let active_view = match model.active_tab {
            TabDashboard => view_dashboard(model, emit)
            TabKeys => view_keys_tab(model, base_domain, emit)
            TabCreds => view_creds_tab(model, emit)
            TabAdmin =>
              if session.user.is_admin() {
                view_admin_tab(model, base_domain, emit)
              } else {
                view_dashboard(model, emit)
              }
          }
          @html.div(class="app-root", [
            @html.a(
              href="#main-content",
              class="skip-link",
              "跳到主要内容",
            ),
            view_header(model, session, emit),
            @html.main_(id="main-content", class="console-main", [active_view]),
            view_secret_dialog(model.secret_modal, base_domain, emit),
            view_confirm_dialog(model.confirm_modal, model.confirm_busy, emit),
            view_password_dialog(
              model.password_form,
              model.password_modal_open,
              emit,
            ),
            view_toast(model.toast, emit),
          ])
        }
      }
  }
}

///|
fn app_root() -> @rabbita.Val[@html.Html] {
  let (model, emit) = @rabbita.create_state_with_init(
    init=emit => (initial_model(), api_get_me(res => emit(BootMeLoaded(res)))),
    update~,
  )
  model.view(m => view(m, emit))
}

///|
extern "js" fn install_dialog_closedby_fallback() -> Unit =
  #| () => {
  #|   if (typeof window === "undefined" || typeof HTMLDialogElement === "undefined") {
  #|     return;
  #|   }
  #|   if ("closedBy" in HTMLDialogElement.prototype) {
  #|     return;
  #|   }
  #|   let pressedDialog = null;
  #|   const isOutside = (e, dialog) => {
  #|     const r = dialog.getBoundingClientRect();
  #|     return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  #|   };
  #|   document.addEventListener("pointerdown", (e) => {
  #|     const target = e.target;
  #|     if (target instanceof HTMLDialogElement && target.open && target.getAttribute("closedby") === "any" && isOutside(e, target)) {
  #|       pressedDialog = target;
  #|     } else {
  #|       pressedDialog = null;
  #|     }
  #|   });
  #|   document.addEventListener("pointerup", (e) => {
  #|     if (pressedDialog && pressedDialog.open && isOutside(e, pressedDialog)) {
  #|       pressedDialog.close();
  #|     }
  #|     pressedDialog = null;
  #|   });
  #| }

///|
fn main {
  install_dialog_closedby_fallback()
  @rabbita.new(app_root).mount("app")
}
