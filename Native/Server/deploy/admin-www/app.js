"use strict";
// Freedom Network admin centre. Talks to the same-origin control plane (/v1/...).
// Tokens live only in sessionStorage and are cleared on sign-out or when the tab closes.

const $ = (s) => document.querySelector(s);
const S = sessionStorage;
let me = null;
let overviewTimer = null;
let users = [];
let current = null;
let videos = [];
let lastOverview = null;

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => (t.hidden = true), 2800);
}
const nf = new Intl.NumberFormat("tr-TR");
function date(ts) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString("tr-TR", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}
function ago(ts) {
  if (!ts) return "—";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 90) return "az önce";
  if (s < 3600) return Math.round(s / 60) + " dk önce";
  if (s < 86400) return Math.round(s / 3600) + " sa önce";
  return Math.round(s / 86400) + " gün önce";
}
function uptime(s) {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return (d ? d + " gün " : "") + h + " sa " + m + " dk";
}

// ---- Session -------------------------------------------------------------------------
async function refreshTokens() {
  const rt = S.getItem("rt");
  if (!rt) return false;
  const r = await fetch("/v1/auth/refresh", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ refresh_token: rt }) });
  if (!r.ok) return false;
  const j = await r.json();
  S.setItem("at", j.access_token);
  S.setItem("rt", j.refresh_token);
  if (j.user) me = j.user;
  return true;
}
async function api(path, body, retry = true) {
  const opts = { method: body === undefined ? "GET" : "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + (S.getItem("at") || "") } };
  if (body !== undefined) opts.body = JSON.stringify(body);
  const r = await fetch(path, opts);
  if (r.status === 401 && retry && (await refreshTokens())) return api(path, body, false);
  if (r.status === 401) { logout(); throw new Error("Oturum süresi doldu, tekrar gir"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || "İstek başarısız (" + r.status + ")");
  return j;
}
function logout() {
  const rt = S.getItem("rt");
  if (rt) fetch("/v1/auth/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ refresh_token: rt }) }).catch(() => {});
  S.clear();
  me = null;
  clearInterval(overviewTimer);
  $("#app").hidden = true;
  $("#drawer").hidden = true;
  $("#login").hidden = false;
}
function showApp() {
  $("#login").hidden = true;
  $("#app").hidden = false;
  $("#whoami").textContent = me ? me.email : "";
  loadOverview();
  clearInterval(overviewTimer);
  overviewTimer = setInterval(() => { if (!document.hidden) loadOverview(true); }, 15000);
}

// Google web client of the Freedom Network project (a public value, not a secret).
const GOOGLE_WEB_CLIENT_ID = "490145785577-sknq2ti4pr8vnj4bg430iqokkp6r0qmi.apps.googleusercontent.com";
let pendingIdToken = null;
async function adminGoogleSignIn(idToken, totpCode) {
  $("#loginError").textContent = "";
  try {
    const body = { id_token: idToken };
    if (totpCode) body.totp_code = totpCode;
    const r = await fetch("/v1/admin/auth/google", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (r.status === 401 && j.totp_required) {
      pendingIdToken = idToken;
      $("#totpForm").hidden = false;
      $("#totp").focus();
      if (j.totp_invalid) throw new Error("Doğrulama kodu hatalı");
      return;
    }
    if (!r.ok) throw new Error(j.error || "Giriş başarısız (" + r.status + ")");
    if (!j.user || !j.user.is_admin) throw new Error("Bu hesabın yönetici yetkisi yok");
    S.setItem("at", j.access_token);
    S.setItem("rt", j.refresh_token);
    me = j.user;
    pendingIdToken = null;
    $("#totp").value = "";
    $("#totpForm").hidden = true;
    showApp();
  } catch (err) {
    $("#loginError").textContent = err.message;
  }
}
$("#totpForm").addEventListener("submit", (e) => { e.preventDefault(); if (pendingIdToken) adminGoogleSignIn(pendingIdToken, $("#totp").value.trim()); });
function setupGoogleButton(tries = 0) {
  const g = window.google && window.google.accounts && window.google.accounts.id;
  if (!g) {
    if (tries > 60) { $("#loginError").textContent = "Google giriş düğmesi yüklenemedi. Sayfayı yenile."; return; }
    setTimeout(() => setupGoogleButton(tries + 1), 250);
    return;
  }
  g.initialize({ client_id: GOOGLE_WEB_CLIENT_ID, callback: (resp) => adminGoogleSignIn(resp.credential), ux_mode: "popup", auto_select: false, cancel_on_tap_outside: true, use_fedcm_for_button: true });
  g.renderButton($("#gbtn"), { theme: "filled_black", size: "large", text: "signin_with", shape: "pill", locale: "tr" });
}
$("#logout").addEventListener("click", logout);

// ---- Tabs ----------------------------------------------------------------------------
const PAGES = { overview: "overview", users: "users", app: "app-page", ads: "ads", notice: "notice", net: "net" };
document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === b));
  Object.values(PAGES).forEach((id) => ($("#" + id).hidden = true));
  $("#" + PAGES[b.dataset.tab]).hidden = false;
  if (b.dataset.tab === "users" && !users.length) loadUsers();
  if (b.dataset.tab === "net") loadNet();
  if (b.dataset.tab !== "overview" && b.dataset.tab !== "users") loadOverview(true);
}));

// ---- Overview ------------------------------------------------------------------------
function kpi(label, value, cls = "") {
  return `<div class="glass kpi ${cls}"><b>${esc(value)}</b><span>${esc(label)}</span></div>`;
}
async function loadOverview(quiet) {
  try {
    const o = await api("/v1/admin/overview");
    lastOverview = o;
    const u = o.users, s = o.server;
    $("#kpis").innerHTML =
      kpi("Toplam kullanıcı", nf.format(u.total_users)) +
      kpi("Pro", nf.format(u.pro_users + u.max_users), "t") +
      kpi("Son 24 saatte yeni", nf.format(u.new_24h), "v") +
      kpi("Şu an bağlı cihaz", nf.format(s.active_devices), "a") +
      kpi("Oturum açık cihaz", nf.format(u.signed_in_devices)) +
      kpi("Android / Windows", nf.format(u.android_devices) + " / " + nf.format(u.windows_devices), "t") +
      kpi("Bugün izlenen reklam", nf.format(u.ads_claims_today), "v") +
      kpi("Askıdaki hesap", nf.format(u.banned_users), "r");
    const max = Math.max(1, ...u.signups_14d);
    $("#signupBars").innerHTML = u.signups_14d.map((n, i) => `<div data-n="${n}"></div>`).join("");
    [...$("#signupBars").children].forEach((el, i) => {
      el.style.height = Math.max(2, (u.signups_14d[i] / max) * 100) + "%";
      el.style.animationDelay = i * 30 + "ms";
    });
    $("#serverFacts").innerHTML = [
      ["Çalışma süresi", uptime(s.uptime_secs)],
      ["Bellek", s.memory_rss_mb + " MB"],
      ["Açık tünel oturumu", nf.format(s.active_sessions)],
      ["Kabul edilen bağlantı", nf.format(s.accepted_conns)],
      ["REALITY (Xray)", s.xray ? "açık" : "kapalı"],
      ["Son 7 günde yeni", nf.format(u.new_7d)],
      ["Google / e-posta hesabı", nf.format(u.google_users) + " / " + nf.format(u.email_users)],
      ["2 adımlı / geçiş anahtarı", nf.format(u.totp_users) + " / " + nf.format(u.passkey_users)],
    ].map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
    const parts = [["Pro", u.pro_users + u.max_users, "c-green"], ["Free", u.free_users, "c-gray"], ["Askıda", u.banned_users, "c-coral"]];
    const total = Math.max(1, parts.reduce((a, p) => a + p[1], 0));
    $("#tierSplit").innerHTML = parts.map((p) => `<div class="${p[2]}"></div>`).join("");
    [...$("#tierSplit").children].forEach((el, i) => (el.style.width = (parts[i][1] / total) * 100 + "%"));
    $("#tierLegend").innerHTML = parts.map((p) => `<span><i class="${p[2]}"></i>${esc(p[0])} ${nf.format(p[1])}</span>`).join("");
    $("#statsTime").textContent = "Güncellendi: " + new Date().toLocaleTimeString("tr-TR");
    fillForms(o, quiet);
  } catch (e) {
    if (!quiet) toast(e.message);
  }
}

// ---- Forms (app, ads, notice) ----------------------------------------------------------
let formsFilled = false;
function fillForms(o, quiet) {
  if (formsFilled && quiet) return;
  formsFilled = true;
  const a = o.app;
  $("#andMin").value = a.android_min_version; $("#andLatest").value = a.android_latest_version;
  $("#winMin").value = a.windows_min_version; $("#winLatest").value = a.windows_latest_version;
  $("#andUrl").value = a.android_update_url; $("#winUrl").value = a.windows_update_url;
  $("#updMsg").value = a.update_message; $("#signupsOff").checked = a.signups_disabled;
  const ad = o.ads;
  $("#adsOn").checked = ad.enabled; $("#adsMinutes").value = ad.reward_minutes; $("#adsCap").value = ad.daily_cap;
  $("#adsMinSecs").value = ad.min_watch_secs; $("#adsClick").value = ad.promo_click_url;
  $("#adsProvider").value = ad.provider; $("#adsUnit").value = ad.admob_unit_id;
  videos = [...(ad.promo_videos || [])];
  renderVideos();
  const sy = o.system;
  $("#maintOn").checked = sy.maintenance_enabled; $("#maintMsg").value = sy.maintenance_message;
  $("#annOn").checked = sy.announcement_enabled; $("#annTitle").value = sy.announcement_title;
  $("#annBody").value = sy.announcement_body; $("#annLevel").value = sy.announcement_level || "info";
}
function renderVideos() {
  $("#videoList").innerHTML = videos.length
    ? videos.map((v, i) => `<div class="video"><b>${i + 1}</b><span title="${esc(v)}">${esc(v)}</span><button type="button" class="ghost small" data-del="${i}">Kaldır</button></div>`).join("")
    : `<p class="muted">Liste boş: hazır 5 reklam oynatılır.</p>`;
}
$("#videoList").addEventListener("click", (e) => {
  const i = e.target.dataset.del;
  if (i !== undefined) { videos.splice(Number(i), 1); renderVideos(); }
});
$("#addVideo").addEventListener("click", () => {
  const v = $("#newVideo").value.trim();
  if (!v.startsWith("https://")) { toast("Adres https:// ile başlamalı"); return; }
  if (!videos.includes(v)) videos.push(v);
  $("#newVideo").value = "";
  renderVideos();
});
$("#resetVideos").addEventListener("click", () => { videos = []; renderVideos(); toast("Kaydedince hazır 5 reklam oynatılır"); });

function busy(form, on) { form.querySelectorAll("button").forEach((b) => (b.disabled = on)); }
async function save(form, fn, ok) {
  busy(form, true);
  try { await fn(); toast(ok); formsFilled = false; await loadOverview(true); } catch (e) { toast(e.message); } finally { busy(form, false); }
}
$("#appForm").addEventListener("submit", (e) => {
  e.preventDefault();
  save(e.target, () => api("/v1/admin/app", {
    android_min_version: $("#andMin").value, android_latest_version: $("#andLatest").value,
    windows_min_version: $("#winMin").value, windows_latest_version: $("#winLatest").value,
    android_update_url: $("#andUrl").value, windows_update_url: $("#winUrl").value,
    update_message: $("#updMsg").value, signups_disabled: $("#signupsOff").checked,
  }), "Uygulama ayarları kaydedildi");
});
$("#adsForm").addEventListener("submit", (e) => {
  e.preventDefault();
  save(e.target, () => api("/v1/admin/ads", {
    enabled: $("#adsOn").checked, provider: $("#adsProvider").value,
    promo_videos: videos, promo_video_url: "", promo_click_url: $("#adsClick").value,
    admob_unit_id: $("#adsUnit").value, reward_minutes: Number($("#adsMinutes").value) || 0,
    daily_cap: Number($("#adsCap").value) || 0, min_watch_secs: Number($("#adsMinSecs").value) || 0,
  }), "Reklam ayarları kaydedildi");
});
$("#annForm").addEventListener("submit", (e) => {
  e.preventDefault();
  save(e.target, () => api("/v1/admin/announcement", { enabled: $("#annOn").checked, title: $("#annTitle").value, body: $("#annBody").value, level: $("#annLevel").value }), "Duyuru kaydedildi");
});
$("#maintForm").addEventListener("submit", (e) => {
  e.preventDefault();
  save(e.target, () => api("/v1/admin/maintenance", { enabled: $("#maintOn").checked, message: $("#maintMsg").value }), "Bakım ayarı kaydedildi");
});

// ---- Users ---------------------------------------------------------------------------
function tierChip(u) {
  if (u.banned) return `<span class="chip r">Askıda</span>`;
  if (u.tier === "max" || u.tier === "pro") return `<span class="chip g">Pro${u.expires_at ? " · " + new Date(u.expires_at * 1000).toLocaleDateString("tr-TR") : ""}</span>`;
  return `<span class="chip">Free</span>`;
}
function userChips(u) {
  let c = tierChip(u);
  if (u.is_superadmin) c += `<span class="chip v">Sahip</span>`;
  if (u.totp_enabled) c += `<span class="chip a">2 adımlı</span>`;
  if (u.google) c += `<span class="chip">Google</span>`;
  return c;
}
function renderUsers() {
  const f = $("#filter").value;
  const list = users.filter((u) =>
    f === "all" ? true : f === "pro" ? !u.banned && (u.tier === "pro" || u.tier === "max") : f === "free" ? !u.banned && u.tier === "free" : f === "banned" ? u.banned : u.totp_enabled);
  $("#userCount").textContent = nf.format(list.length) + " kişi";
  $("#userList").innerHTML = list.length ? list.map((u, i) => `
    <div class="urow" data-id="${u.id}">
      <div class="avatar ${u.tier !== "free" && !u.banned ? "pro" : ""}">${esc((u.email || "?")[0].toUpperCase())}</div>
      <div><div class="mail">${esc(u.email)}</div><div class="sub">${u.username ? "@" + esc(u.username) + " · " : ""}${nf.format(u.devices)} cihaz · katıldı ${esc(ago(u.created_at))}</div></div>
      <div class="chips">${userChips(u)}</div>
      <span class="muted">›</span>
    </div>`).join("") : `<div class="empty">Kimse bulunamadı</div>`;
  [...$("#userList").children].forEach((el, i) => (el.style.animationDelay = Math.min(i, 20) * 18 + "ms"));
}
async function loadUsers() {
  try {
    const j = await api("/v1/admin/users?q=" + encodeURIComponent($("#q").value.trim()));
    users = j.users || [];
    renderUsers();
  } catch (e) { toast(e.message); }
}
$("#searchForm").addEventListener("submit", (e) => { e.preventDefault(); loadUsers(); });
$("#filter").addEventListener("change", renderUsers);
$("#userList").addEventListener("click", (e) => {
  const row = e.target.closest(".urow");
  if (row) openUser(Number(row.dataset.id));
});

// ---- One user ------------------------------------------------------------------------
async function openUser(id) {
  try {
    const j = await api("/v1/admin/user?id=" + id);
    current = j;
    renderDrawer();
    $("#drawer").hidden = false;
  } catch (e) { toast(e.message); }
}
function renderDrawer() {
  const u = current.user;
  $("#dEmail").textContent = u.email;
  $("#dSub").textContent = (u.username ? "@" + u.username + " · " : "") + "Kimlik " + u.id;
  $("#dChips").innerHTML = userChips(u);
  $("#dFacts").innerHTML = [
    ["Katıldı", date(u.created_at)],
    ["Son değişiklik", date(u.updated_at)],
    ["Paket bitişi", u.tier === "free" ? "—" : u.expires_at ? date(u.expires_at) : "süresiz"],
    ["Giriş yolları", [u.google ? "Google" : "", u.has_password ? "e-posta" : "", u.passkeys ? u.passkeys + " geçiş anahtarı" : ""].filter(Boolean).join(", ") || "—"],
    ["Bağlı cihaz (şimdi)", u.active_devices + " / " + u.max_devices],
    ["Bugün izlenen reklam", u.ads_today],
    ...(u.banned ? [["Askı nedeni", u.ban_reason || "—"], ["Askı tarihi", date(u.banned_at)]] : []),
  ].map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
  $("#dDevices").innerHTML = current.sessions.length
    ? current.sessions.map((d) => `<div class="device"><div>${esc(d.name)}<small>açıldı ${esc(date(d.created_at))} · son ${esc(ago(d.last_seen))}</small></div><button class="ghost small" data-dev="${esc(d.id)}">Çıkar</button></div>`).join("")
    : `<p class="muted">Açık oturum yok</p>`;
  const own = u.is_superadmin;
  $("#aBan").textContent = u.banned ? "Askıyı kaldır" : "Askıya al";
  $("#aBan").disabled = own;
  $("#aDelete").disabled = own;
  $("#pApply").disabled = own;
  $("#aRevoke").disabled = own;
  $("#aTotp").disabled = !u.totp_enabled;
  $("#delConfirm").value = "";
}
async function act(path, body, ok) {
  try {
    const j = await api(path, body);
    toast(ok);
    if (path.endsWith("/delete")) { $("#drawer").hidden = true; await loadUsers(); return; }
    await openUser(current.user.id);
    const i = users.findIndex((x) => x.id === current.user.id);
    if (i >= 0) { users[i] = current.user; renderUsers(); }
    return j;
  } catch (e) { toast(e.message); }
}
$("#dClose").addEventListener("click", () => ($("#drawer").hidden = true));
$("#drawer").addEventListener("click", (e) => { if (e.target.id === "drawer") $("#drawer").hidden = true; });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("#drawer").hidden = true; });
$("#pLife").addEventListener("change", () => ($("#pDays").disabled = $("#pLife").checked));
$("#pApply").addEventListener("click", () => act("/v1/admin/user/plan", { id: current.user.id, tier: $("#pTier").value, days: Number($("#pDays").value) || 30, lifetime: $("#pLife").checked }, "Paket güncellendi"));
$("#dDevices").addEventListener("click", (e) => {
  const d = e.target.dataset.dev;
  if (d) act("/v1/admin/user/revoke", { id: current.user.id, device: d }, "Cihazdan çıkış yapıldı");
});
$("#aRevoke").addEventListener("click", () => { if (confirm("Bu kişi tüm cihazlardan çıkarılsın mı?")) act("/v1/admin/user/revoke", { id: current.user.id }, "Tüm cihazlardan çıkarıldı"); });
$("#aTotp").addEventListener("click", () => { if (confirm("İki adımlı doğrulama kapatılsın mı?")) act("/v1/admin/user/reset-2fa", { id: current.user.id }, "İki adımlı doğrulama kapatıldı"); });
$("#aKey").addEventListener("click", () => { if (confirm("Tünel anahtarı yenilensin mi? Açık bağlantılar kopar, uygulama yeniden bağlanır.")) act("/v1/admin/user/rotate-key", { id: current.user.id }, "Tünel anahtarı yenilendi"); });
$("#aBan").addEventListener("click", () => {
  const u = current.user;
  if (!u.banned && !confirm(u.email + " askıya alınsın mı? Tüm cihazlardan çıkarılır.")) return;
  act("/v1/admin/user/ban", { id: u.id, banned: !u.banned, reason: $("#banReason").value }, u.banned ? "Askı kaldırıldı" : "Askıya alındı");
});
$("#aDelete").addEventListener("click", () => {
  act("/v1/admin/user/delete", { id: current.user.id, confirm_email: $("#delConfirm").value }, "Hesap silindi");
});

// ---- Start ---------------------------------------------------------------------------
(async () => {
  if (S.getItem("rt") && (await refreshTokens().catch(() => false)) && me && me.is_admin) showApp();
  else { S.clear(); $("#login").hidden = false; }
  setupGoogleButton();
})();

// ---- Network reports ------------------------------------------------------------------
function yn(v, yes, no) {
  if (v === null || v === undefined) return '<span class="chip">bilinmiyor</span>';
  return v ? `<span class="chip g">${esc(yes)}</span>` : `<span class="chip r">${esc(no)}</span>`;
}
async function loadNet() {
  try {
    const d = await api("/v1/admin/diag?limit=60");
    const s = d.summary;
    $("#netTime").textContent = nf.format(s.count) + " rapor";
    $("#netKpis").innerHTML =
      kpi("Bağlanabildi", s.connected_pct + "%") +
      kpi("HTTPS açılıyor", s.intercepted_pct + "%") +
      kpi("DNS değiştirilmiş", s.dns_poisoned_pct + "%") +
      kpi("UDP kapalı", s.udp_blocked_pct + "%") +
      kpi("Ad filtresi", (s.hello_blocked_pct || 0) + "%");
    $("#netRoutes").innerHTML = s.top_routes.length
      ? s.top_routes.map((r) => `<span class="chip v">${esc(r.name)} · ${nf.format(r.count)}</span>`).join("")
      : '<span class="muted">Henüz yok</span>';
    $("#netErrors").innerHTML = s.top_errors.length
      ? s.top_errors.map((e) => `<div>${esc(e.name)} <b>×${nf.format(e.count)}</b></div>`).join("")
      : "Henüz yok";
    const sni = (list, cls) => (list || []).map((x) => `<span class="chip ${cls}">${esc(x.name)} · ${nf.format(x.count)}</span>`).join("");
    $("#netSni").innerHTML = (s.top_sni_clean || []).length || (s.top_sni_inspected || []).length
      ? sni(s.top_sni_clean, "g") + sni(s.top_sni_inspected, "r")
      : '<span class="muted">Henüz yok</span>';
    $("#netList").innerHTML = d.reports.length ? d.reports.map((r) => {
      const ports = (r.tcp || []).map((p) => `<span class="chip ${p.ok ? "g" : "r"}">${esc(p.port)}${p.ok ? " · " + esc(p.ms) + " ms" : ""}</span>`).join("");
      const routes = (r.routes || []).map((x) => `<span class="chip ${x.kept ? "v" : ""}" title="${esc(x.reason)}">${esc(x.name)}</span>`).join("");
      const head = `${esc(r.platform)} ${esc(r.app)} · ${esc(r.os)} · ${esc(r.net)}${r.own ? " · senin" : ""}`;
      const result = r.connected
        ? `<span class="chip g">Bağlandı: ${esc(r.route)}${r.connect_ms ? " · " + esc(r.connect_ms) + " ms" : ""}</span>`
        : `<span class="chip r">Bağlanamadı${r.error ? ": " + esc(r.error) : ""}</span>`;
      return `<div class="nrow"><div><b>${head}</b><div class="muted">${esc(ago(r.received_at))}${r.proxy && r.proxy !== "none" ? " · ağ proxy'si: " + esc(r.proxy) : ""}${r.tls_issuer ? " · sertifika: " + esc(r.tls_issuer) : ""}</div></div>
        <div class="chips">${result}${yn(!r.tls_intercepted, "HTTPS temiz", "HTTPS açılıyor")}${yn(!r.dns_poisoned, "DNS temiz", "DNS değişmiş")}${yn(r.udp_ok, "UDP açık", "UDP kapalı")}${yn(r.reality_sni_ok, "REALITY geçiyor", "REALITY engelli")}${r.hello_blocked ? '<span class="chip r">Ad filtresi: parçalı selamlama</span>' : ""}</div>
        <div class="chips">${ports}</div><div class="chips">${routes}</div>${(r.sni_clean || []).length || (r.sni_inspected || []).length ? `<div class="chips">${(r.sni_clean || []).map((n) => `<span class="chip g" title="Sertifika gerçek">${esc(n)}</span>`).join("")}${(r.sni_inspected || []).map((n) => `<span class="chip r" title="Ağ yeniden imzalıyor">${esc(n)}</span>`).join("")}</div>` : ""}</div>`;
    }).join("") : '<div class="pad muted">Henüz rapor yok. Uygulama bir ağı denediğinde burada görünür.</div>';
  } catch (e) {
    toast(e.message);
  }
}
