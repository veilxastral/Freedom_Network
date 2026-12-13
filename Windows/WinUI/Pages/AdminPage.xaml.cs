using System.Text.Json;
using System.Text.Json.Nodes;
using FreedomNetwork.Services;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Shapes;

namespace FreedomNetwork.Pages;

/// <summary>
/// The owner's admin centre: dashboard, users, app rules, ads, announcement and maintenance.
/// Every call goes to the server with this computer's session; the server checks that the
/// session belongs to the owner. Texts are Turkish only: one person sees this page.
/// </summary>
public sealed partial class AdminPage : Page
{
    private JsonNode? _overview;
    private string _section = "overview";
    private long _openUser;
    private string _query = "";
    private string _filter = "all";
    private List<JsonNode> _users = new();
    private CancellationTokenSource? _search;
    private DispatcherTimer? _tick;

    public AdminPage()
    {
        InitializeComponent();
        Fx.Springy(RefreshButton, 1.03f, 0.96f);
        Loaded += async (_, _) =>
        {
            if (App.AdminSection.Length > 0 && Sections.Items.FirstOrDefault(i => i.Tag as string == App.AdminSection) is { } start)
            {
                Sections.SelectedItem = start;
                _section = App.AdminSection;
            }
            await LoadOverviewAsync();
            if (_section != "overview") Render();
            _tick = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
            _tick.Tick += async (_, _) =>
            {
                if (_section == "overview") await LoadOverviewAsync();
            };
            _tick.Start();
        };
        Unloaded += (_, _) =>
        {
            _tick?.Stop();
            _search?.Cancel();
        };
    }

    // ------------------------------------------------------------------------------
    // Data
    // ------------------------------------------------------------------------------

    private static bool Preview => App.AdminPreview;

    private async Task<ApiResult?> GetAsync(string path) =>
        Preview ? new ApiResult(System.Net.HttpStatusCode.OK, AdminPreviewData.For(path), "") : await Account.GetAsync(path);

    private async Task<bool> PostAsync(string path, object body, string done)
    {
        if (Preview)
        {
            Show("Önizleme: değişiklik gönderilmedi", InfoBarSeverity.Informational);
            return false;
        }
        var r = await Account.PostAsync(path, body);
        if (r is null)
        {
            Show(Loc.Get("SessionEnded"), InfoBarSeverity.Warning);
            return false;
        }
        if (!r.Ok)
        {
            Show(r.Error, InfoBarSeverity.Error);
            return false;
        }
        Show(done, InfoBarSeverity.Success);
        return true;
    }

    private async Task LoadOverviewAsync()
    {
        var r = await GetAsync("/v1/admin/overview");
        if (r is null)
        {
            SubTitle.Text = Loc.Get("SessionEnded");
            return;
        }
        if (!r.Ok)
        {
            SubTitle.Text = r.Error;
            if (_overview is null) RenderError(r.Error);
            return;
        }
        _overview = r.Body;
        SubTitle.Text = "Güncellendi " + DateTime.Now.ToString("t");
        if (_section == "overview" || Body.Children.Count == 0) Render();
    }

    private async Task LoadUsersAsync()
    {
        _search?.Cancel();
        var cts = _search = new CancellationTokenSource();
        try { await Task.Delay(_query.Length > 0 ? 300 : 0, cts.Token); }
        catch (TaskCanceledException) { return; }
        var r = await GetAsync("/v1/admin/users?q=" + Uri.EscapeDataString(_query.Trim()));
        if (cts.IsCancellationRequested) return;
        _users = r?.Body?["users"] is JsonArray arr ? arr.Where(n => n is not null).Select(n => n!).ToList() : new();
        if (_section == "users" && _openUser == 0) RenderUserList();
    }

    // ------------------------------------------------------------------------------
    // Navigation
    // ------------------------------------------------------------------------------

    private async void OnRefreshClick(object sender, RoutedEventArgs e)
    {
        await LoadOverviewAsync();
        if (_section == "users") await LoadUsersAsync();
        if (_section != "overview") Render();
    }

    private void OnSectionChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        _section = sender.SelectedItem?.Tag as string ?? "overview";
        _openUser = 0;
        Render();
        Scroller.ChangeView(null, 0, null, true);
    }

    private void Render()
    {
        Body.Children.Clear();
        switch (_section)
        {
            case "users":
                if (_openUser != 0) _ = RenderUserAsync(_openUser);
                else
                {
                    RenderUserList();
                    _ = LoadUsersAsync();
                }
                break;
            case "app": RenderApp(); break;
            case "ads": RenderAds(); break;
            case "notice": RenderNotice(); break;
            default: RenderOverview(); break;
        }
    }

    private void RenderError(string text)
    {
        Body.Children.Clear();
        var panel = new StackPanel { Spacing = 12 };
        panel.Children.Add(Title("Sunucuya ulaşılamadı"));
        panel.Children.Add(Sub(text));
        Body.Children.Add(Card(panel));
    }

    // ------------------------------------------------------------------------------
    // Overview
    // ------------------------------------------------------------------------------

    private void RenderOverview()
    {
        var o = _overview;
        if (o is null)
        {
            Body.Children.Add(Card(Sub("Yükleniyor…")));
            return;
        }
        var u = o["users"];
        var srv = o["server"];
        Body.Children.Add(Section("Kullanıcılar"));
        Body.Children.Add(KpiGrid(new (string, string, string?)[]
        {
            ("Toplam kullanıcı", I(u, "total_users").ToString(), null),
            ("Pro ve Max", (I(u, "pro_users") + I(u, "max_users")).ToString(), "FnAccent"),
            ("Yeni (24 saat)", I(u, "new_24h").ToString(), null),
            ("Yeni (7 gün)", I(u, "new_7d").ToString(), null),
            ("Yasaklı", I(u, "banned_users").ToString(), I(u, "banned_users") > 0 ? "FnDanger" : null),
            ("İki adımlı açık", I(u, "totp_users").ToString(), null),
        }));
        if (u?["signups_14d"] is JsonArray days && days.Count > 0)
            Body.Children.Add(Chart(days.Select(d => d is JsonValue v && v.TryGetValue<int>(out var n) ? n : 0).ToList()));

        Body.Children.Add(Section("Cihazlar ve kullanım"));
        Body.Children.Add(KpiGrid(new (string, string, string?)[]
        {
            ("Oturum açık cihaz", I(u, "signed_in_devices").ToString(), null),
            ("Son 24 saat aktif", I(u, "active_24h_devices").ToString(), "FnAccent"),
            ("Android", I(u, "android_devices").ToString(), null),
            ("Windows", I(u, "windows_devices").ToString(), null),
            ("Bugün izlenen reklam", I(u, "ads_claims_today").ToString(), null),
            ("Şu an bağlı", I(srv, "active_sessions").ToString(), "FnTeal"),
        }));

        Body.Children.Add(Section("Sunucu"));
        var rows = new StackPanel { Spacing = 0 };
        rows.Children.Add(InfoRow("", "Çalışma süresi", Uptime(L(srv, "uptime_secs"))));
        rows.Children.Add(InfoRow("", "Bellek", $"{L(srv, "memory_rss_mb")} MB"));
        rows.Children.Add(InfoRow("", "Xray (VLESS Reality)", B(srv, "xray") ? "Açık" : "Kapalı"));
        rows.Children.Add(InfoRow("", "Kayıt dağılımı", $"Google {I(u, "google_users")} · E-posta {I(u, "email_users")}"));
        Body.Children.Add(Card(rows));
    }

    private FrameworkElement KpiGrid(IReadOnlyList<(string Label, string Value, string? Tint)> items)
    {
        var grid = new Grid { ColumnSpacing = 12, RowSpacing = 12 };
        const int cols = 3;
        for (var c = 0; c < cols; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        for (var r = 0; r < (items.Count + cols - 1) / cols; r++) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        for (var i = 0; i < items.Count; i++)
        {
            var (label, value, tint) = items[i];
            var panel = new StackPanel { Spacing = 4 };
            panel.Children.Add(new TextBlock { Text = label, FontSize = 12.5, Foreground = Res("FnText3"), TextTrimming = TextTrimming.CharacterEllipsis });
            panel.Children.Add(new TextBlock
            {
                Text = value,
                FontSize = 28,
                FontWeight = FontWeights.SemiBold,
                Foreground = Res(tint ?? "FnText"),
            });
            var card = new Border
            {
                Style = (Style)Application.Current.Resources["FnCard"],
                Padding = new Thickness(18, 14, 18, 14),
                Child = panel,
            };
            Fx.Springy(card, 1.02f, 0.99f);
            Grid.SetRow(card, i / cols);
            Grid.SetColumn(card, i % cols);
            grid.Children.Add(card);
        }
        return grid;
    }

    private FrameworkElement Chart(List<int> days)
    {
        var max = Math.Max(1, days.Max());
        var bars = new Grid { Height = 140, ColumnSpacing = 8 };
        var board = new Storyboard();
        for (var i = 0; i < days.Count; i++)
        {
            bars.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var h = Math.Max(4, 140.0 * days[i] / max);
            var scale = new ScaleTransform { ScaleY = Motion.Enabled ? 0 : 1 };
            var bar = new Rectangle
            {
                Height = h,
                RadiusX = 6,
                RadiusY = 6,
                VerticalAlignment = VerticalAlignment.Bottom,
                Fill = days[i] > 0 ? (Brush)Application.Current.Resources["FnAccentGradient"] : Res("FnLine"),
                RenderTransformOrigin = new Windows.Foundation.Point(0.5, 1),
                RenderTransform = scale,
            };
            ToolTipService.SetToolTip(bar, $"{days[i]} kayıt");
            Grid.SetColumn(bar, i);
            bars.Children.Add(bar);
            if (Motion.Enabled)
            {
                var grow = new DoubleAnimation
                {
                    To = 1,
                    BeginTime = TimeSpan.FromMilliseconds(30 * i),
                    Duration = TimeSpan.FromMilliseconds(600),
                    EasingFunction = new ExponentialEase { EasingMode = EasingMode.EaseOut, Exponent = 5 },
                };
                Storyboard.SetTarget(grow, scale);
                Storyboard.SetTargetProperty(grow, "ScaleY");
                board.Children.Add(grow);
            }
        }
        if (Motion.Enabled) bars.Loaded += (_, _) => board.Begin();

        var head = new Grid();
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.Children.Add(Title("Son 14 gün kayıt"));
        var total = Sub($"toplam {days.Sum()}");
        Grid.SetColumn(total, 1);
        head.Children.Add(total);

        var foot = new Grid();
        foot.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        foot.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        foot.Children.Add(new TextBlock { Text = "14 gün önce", FontSize = 11.5, Foreground = Res("FnText3") });
        var today = new TextBlock { Text = "bugün", FontSize = 11.5, Foreground = Res("FnText3") };
        Grid.SetColumn(today, 1);
        foot.Children.Add(today);

        var panel = new StackPanel { Spacing = 14 };
        panel.Children.Add(head);
        panel.Children.Add(bars);
        panel.Children.Add(foot);
        return Card(panel);
    }

    // ------------------------------------------------------------------------------
    // Users
    // ------------------------------------------------------------------------------

    private void RenderUserList()
    {
        Body.Children.Clear();
        var search = new TextBox
        {
            PlaceholderText = "E-posta, kullanıcı adı veya numara ara",
            Text = _query,
            CornerRadius = new CornerRadius(14),
            Padding = new Thickness(14, 10, 14, 10),
        };
        search.TextChanged += async (_, _) =>
        {
            _query = search.Text;
            await LoadUsersAsync();
        };
        var filters = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var (id, label) in new[] { ("all", "Hepsi"), ("paid", "Pro ve Max"), ("free", "Ücretsiz"), ("banned", "Yasaklı"), ("admin", "Yönetici") })
        {
            var chip = Chip(label, _filter == id);
            chip.Click += (_, _) =>
            {
                _filter = id;
                RenderUserList();
            };
            filters.Children.Add(chip);
        }
        var top = new StackPanel { Spacing = 12 };
        top.Children.Add(search);
        top.Children.Add(filters);
        Body.Children.Add(top);

        var list = _users.Where(u => _filter switch
        {
            "paid" => S(u, "tier") is "pro" or "max",
            "free" => S(u, "tier") is not ("pro" or "max") && !B(u, "is_superadmin"),
            "banned" => B(u, "banned"),
            "admin" => B(u, "is_admin") || B(u, "is_superadmin"),
            _ => true,
        }).ToList();
        Body.Children.Add(Section($"{list.Count} kullanıcı"));
        var rows = new StackPanel { Spacing = 6 };
        if (list.Count == 0) rows.Children.Add(Sub(_users.Count == 0 ? "Yükleniyor…" : "Kimse bulunamadı"));
        foreach (var u in list.Take(200))
        {
            var bits = new List<string> { TierLabel(u), $"{I(u, "devices")} cihaz" };
            if (B(u, "totp_enabled")) bits.Add("2FA");
            if (B(u, "google")) bits.Add("Google");
            var name = S(u, "username");
            var row = new Grid { ColumnSpacing = 14, Padding = new Thickness(14, 10, 14, 10) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.Children.Add(Avatar(S(u, "email"), S(u, "tier") is "pro" or "max" || B(u, "is_superadmin")));
            var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            text.Children.Add(new TextBlock { Text = S(u, "email"), Style = (Style)Application.Current.Resources["FnRowTitle"], TextTrimming = TextTrimming.CharacterEllipsis });
            text.Children.Add(Sub((name.Length > 0 ? "@" + name + " · " : "") + string.Join(" · ", bits)));
            Grid.SetColumn(text, 1);
            row.Children.Add(text);
            if (B(u, "banned"))
            {
                var badge = Badge("Yasaklı", "FnDanger");
                Grid.SetColumn(badge, 2);
                row.Children.Add(badge);
            }
            var button = new Button
            {
                Style = (Style)Application.Current.Resources["FnGlassButton"],
                Height = double.NaN,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Content = row,
            };
            var id = L(u, "id");
            button.Click += (_, _) =>
            {
                _openUser = id;
                Render();
            };
            rows.Children.Add(button);
        }
        Body.Children.Add(rows);
    }

    private async Task RenderUserAsync(long id)
    {
        Body.Children.Clear();
        var back = new Button { Style = (Style)Application.Current.Resources["FnGlassButton"], Width = 220, HorizontalAlignment = HorizontalAlignment.Left };
        var backRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        backRow.Children.Add(new FontIcon { Glyph = "", FontSize = 13 });
        backRow.Children.Add(new TextBlock { Text = "Kullanıcı listesi" });
        back.Content = backRow;
        back.Click += (_, _) =>
        {
            _openUser = 0;
            Render();
        };
        Body.Children.Add(back);

        var r = await GetAsync($"/v1/admin/user?id={id}");
        if (_openUser != id) return;
        if (r is null || !r.Ok || r.Body?["user"] is not JsonNode u)
        {
            Body.Children.Add(Card(Sub(r?.Error ?? Loc.Get("SessionEnded"))));
            return;
        }
        var email = S(u, "email");
        var owner = B(u, "is_superadmin");

        // Identity
        var head = new Grid { ColumnSpacing = 16 };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.Children.Add(Avatar(email, S(u, "tier") != "free" || owner, 52));
        var who = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Spacing = 2 };
        who.Children.Add(new TextBlock { Text = email, FontSize = 19, FontWeight = FontWeights.SemiBold, Foreground = Res("FnText"), TextTrimming = TextTrimming.CharacterEllipsis });
        who.Children.Add(Sub(S(u, "username") is { Length: > 0 } un ? "@" + un : "Kullanıcı adı yok"));
        Grid.SetColumn(who, 1);
        head.Children.Add(who);
        var tierBadge = Badge(TierLabel(u), B(u, "banned") ? "FnDanger" : "FnAccent");
        Grid.SetColumn(tierBadge, 2);
        head.Children.Add(tierBadge);
        var facts = new StackPanel();
        facts.Children.Add(head);
        facts.Children.Add(new Border { Height = 14 });
        facts.Children.Add(InfoRow("", "Plan bitişi", L(u, "expires_at") > 0 ? Date(L(u, "expires_at")) : "Süresiz"));
        facts.Children.Add(InfoRow("", "Kayıt", Date(L(u, "created_at"))));
        var ways = new List<string>();
        if (B(u, "google")) ways.Add("Google");
        if (B(u, "has_password")) ways.Add("Şifre");
        if (I(u, "passkeys") > 0) ways.Add($"Geçiş anahtarı {I(u, "passkeys")}");
        if (B(u, "totp_enabled")) ways.Add("2FA");
        facts.Children.Add(InfoRow("", "Giriş yolu", ways.Count > 0 ? string.Join(" · ", ways) : "—"));
        facts.Children.Add(InfoRow("", "Bugün izlenen reklam", I(u, "ads_today").ToString()));
        if (B(u, "banned"))
            facts.Children.Add(InfoRow("", "Yasak nedeni", S(u, "ban_reason") is { Length: > 0 } why ? why : "—"));
        Body.Children.Add(Card(facts));

        // Plan
        if (!owner)
        {
            Body.Children.Add(Section("Plan ver"));
            var tier = new ComboBox { Header = "Plan", MinWidth = 160, ItemsSource = new[] { "Ücretsiz", "Pro", "Max" }, SelectedIndex = 1 };
            var days = new NumberBox { Header = "Gün", Value = 30, Minimum = 1, Maximum = 3650, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact, MinWidth = 140 };
            var lifetime = new ToggleSwitch { Header = "Süresiz", OnContent = "Açık", OffContent = "Kapalı" };
            lifetime.Toggled += (_, _) => days.IsEnabled = !lifetime.IsOn;
            var apply = PrimaryButton("Planı uygula");
            apply.Click += async (_, _) =>
            {
                var t = tier.SelectedIndex switch { 0 => "free", 2 => "max", _ => "pro" };
                var d = double.IsNaN(days.Value) ? 30 : (long)days.Value;
                if (await PostAsync("/v1/admin/user/plan", new Dictionary<string, object?> { ["id"] = id, ["tier"] = t, ["days"] = d, ["lifetime"] = lifetime.IsOn }, "Plan güncellendi"))
                    await RenderUserAsync(id);
            };
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 16 };
            row.Children.Add(tier);
            row.Children.Add(days);
            row.Children.Add(lifetime);
            var panel = new StackPanel { Spacing = 14 };
            panel.Children.Add(row);
            panel.Children.Add(apply);
            Body.Children.Add(Card(panel));
        }

        // Devices
        var sessions = r.Body?["sessions"] as JsonArray ?? new JsonArray();
        Body.Children.Add(Section($"Cihazlar ({sessions.Count})"));
        var devs = new StackPanel();
        if (sessions.Count == 0) devs.Children.Add(Sub("Oturum açık cihaz yok"));
        foreach (var s in sessions)
        {
            if (s is null) continue;
            var devId = S(s, "id");
            var name = S(s, "name") is { Length: > 0 } n ? n : "Cihaz";
            var line = new Grid { ColumnSpacing = 12, Padding = new Thickness(0, 8, 0, 8) };
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            line.Children.Add(new FontIcon { Glyph = name.Contains("windows", StringComparison.OrdinalIgnoreCase) ? "" : "", FontSize = 18, Foreground = Res("FnText2") });
            var t = new StackPanel();
            t.Children.Add(new TextBlock { Text = name, Style = (Style)Application.Current.Resources["FnRowTitle"] });
            t.Children.Add(Sub("Son görülme " + Date(L(s, "last_seen"))));
            Grid.SetColumn(t, 1);
            line.Children.Add(t);
            var kick = SmallButton("Çıkar", danger: true);
            kick.Click += async (_, _) =>
            {
                if (await PostAsync("/v1/admin/user/revoke", new Dictionary<string, object?> { ["id"] = id, ["device"] = devId }, "Cihazın oturumu kapatıldı"))
                    await RenderUserAsync(id);
            };
            Grid.SetColumn(kick, 2);
            line.Children.Add(kick);
            devs.Children.Add(line);
        }
        Body.Children.Add(Card(devs));

        // Security
        Body.Children.Add(Section("Güvenlik"));
        var sec = new StackPanel { Spacing = 10 };
        var selfAccount = string.Equals(email, Account.Current?.Email, StringComparison.OrdinalIgnoreCase);
        if (!selfAccount && sessions.Count > 0)
            sec.Children.Add(ActionRow("", "Tüm cihazlardan çıkar", "Hesap her cihazda kapanır, tekrar giriş gerekir.", "Çıkar", true,
                async () => await Confirm("Tüm cihazlardan çıkarılsın mı?", $"{email} hesabı açık olan her cihazda kapanır.", "Çıkar")
                    && await PostAsync("/v1/admin/user/revoke", new Dictionary<string, object?> { ["id"] = id }, "Bütün oturumlar kapatıldı"),
                id));
        if (B(u, "totp_enabled"))
            sec.Children.Add(ActionRow("", "İki adımlı doğrulamayı sıfırla", "Telefonunu kaybeden kullanıcı için.", "Sıfırla", true,
                async () => await Confirm("İki adımlı doğrulama sıfırlansın mı?", $"{email} bir sonraki girişte kod istenmeden girer.", "Sıfırla")
                    && await PostAsync("/v1/admin/user/reset-2fa", new Dictionary<string, object?> { ["id"] = id }, "İki adımlı doğrulama sıfırlandı"),
                id));
        sec.Children.Add(ActionRow("", "Tünel anahtarını yenile", "Elle kopyalanmış eski bağlantılar çalışmaz olur.", "Yenile", false,
            async () => await Confirm("Tünel anahtarı yenilensin mi?", "Uygulama yeni anahtarı kendisi alır.", "Yenile")
                && await PostAsync("/v1/admin/user/rotate-key", new Dictionary<string, object?> { ["id"] = id }, "Anahtar yenilendi"),
            id));
        if (!owner)
        {
            var admin = B(u, "is_admin");
            sec.Children.Add(ActionRow("", admin ? "Yönetici yetkisini al" : "Yönetici yap", "Yönetim ekranı yine yalnızca sahip hesabında açılır.", admin ? "Al" : "Ver", admin,
                async () => await PostAsync("/v1/admin/users/role", new Dictionary<string, object?> { ["email"] = email, ["is_admin"] = !admin }, admin ? "Yetki alındı" : "Yönetici yapıldı"),
                id));
        }
        Body.Children.Add(Card(sec));

        // Ban and delete
        if (!owner)
        {
            Body.Children.Add(Section("Yasak ve silme"));
            var ban = new StackPanel { Spacing = 12 };
            if (!B(u, "banned"))
            {
                var reason = new TextBox { Header = "Neden (kullanıcı görür)", MaxLength = 200, CornerRadius = new CornerRadius(12) };
                var go = SmallButton("Yasakla", danger: true);
                go.Click += async (_, _) =>
                {
                    if (await Confirm($"{email} yasaklansın mı?", "Bütün cihazlarda oturumu kapanır ve tekrar giremez.", "Yasakla")
                        && await PostAsync("/v1/admin/user/ban", new Dictionary<string, object?> { ["id"] = id, ["banned"] = true, ["reason"] = reason.Text.Trim() }, "Kullanıcı yasaklandı"))
                        await RenderUserAsync(id);
                };
                ban.Children.Add(reason);
                ban.Children.Add(go);
            }
            else
            {
                var lift = PrimaryButton("Yasağı kaldır");
                lift.Click += async (_, _) =>
                {
                    if (await PostAsync("/v1/admin/user/ban", new Dictionary<string, object?> { ["id"] = id, ["banned"] = false }, "Yasak kaldırıldı"))
                        await RenderUserAsync(id);
                };
                ban.Children.Add(lift);
            }
            var del = SmallButton("Hesabı sil", danger: true);
            del.Click += async (_, _) =>
            {
                var box = new TextBox { PlaceholderText = email };
                var panel = new StackPanel { Spacing = 12 };
                panel.Children.Add(new TextBlock { Text = $"Bu geri alınamaz. Onaylamak için e-postayı aynen yaz: {email}", TextWrapping = TextWrapping.Wrap });
                panel.Children.Add(box);
                var dialog = new ContentDialog
                {
                    XamlRoot = XamlRoot,
                    Title = "Hesap kalıcı olarak silinsin mi?",
                    Content = panel,
                    PrimaryButtonText = "Sil",
                    CloseButtonText = Loc.Get("Cancel"),
                    IsPrimaryButtonEnabled = false,
                };
                box.TextChanged += (_, _) => dialog.IsPrimaryButtonEnabled = string.Equals(box.Text.Trim(), email, StringComparison.OrdinalIgnoreCase);
                if (await dialog.ShowAsync() == ContentDialogResult.Primary
                    && await PostAsync("/v1/admin/user/delete", new Dictionary<string, object?> { ["id"] = id, ["confirm_email"] = box.Text.Trim() }, "Hesap silindi"))
                {
                    _openUser = 0;
                    Render();
                }
            };
            ban.Children.Add(new Border { Height = 1, Background = Res("FnGlassLine"), Margin = new Thickness(0, 6, 0, 6) });
            ban.Children.Add(del);
            Body.Children.Add(Card(ban));
        }
    }

    private FrameworkElement ActionRow(string glyph, string title, string sub, string action, bool danger, Func<Task<bool>> run, long id)
    {
        var line = new Grid { ColumnSpacing = 14 };
        line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        line.Children.Add(IconChip(glyph, danger ? "FnDanger" : "FnTeal"));
        var t = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        t.Children.Add(new TextBlock { Text = title, Style = (Style)Application.Current.Resources["FnRowTitle"] });
        t.Children.Add(Sub(sub));
        Grid.SetColumn(t, 1);
        line.Children.Add(t);
        var b = SmallButton(action, danger);
        b.Click += async (_, _) =>
        {
            b.IsEnabled = false;
            try
            {
                if (await run()) await RenderUserAsync(id);
            }
            finally
            {
                b.IsEnabled = true;
            }
        };
        Grid.SetColumn(b, 2);
        line.Children.Add(b);
        return line;
    }

    private async Task<bool> Confirm(string title, string body, string action)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = title,
            Content = new TextBlock { Text = body, TextWrapping = TextWrapping.Wrap },
            PrimaryButtonText = action,
            CloseButtonText = Loc.Get("Cancel"),
            DefaultButton = ContentDialogButton.Close,
        };
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    }

    // ------------------------------------------------------------------------------
    // App rules
    // ------------------------------------------------------------------------------

    private void RenderApp()
    {
        var a = _overview?["app"];
        Body.Children.Add(Section("Kayıtlar"));
        var signups = new ToggleSwitch
        {
            Header = "Yeni hesap açılışı",
            IsOn = !B(a, "signups_disabled"),
            OnContent = "Açık: herkes hesap açabilir",
            OffContent = "Kapalı: yalnızca mevcut hesaplar girebilir",
        };
        signups.Toggled += async (_, _) =>
        {
            if (await PostAsync("/v1/admin/app", new Dictionary<string, object?> { ["signups_disabled"] = !signups.IsOn }, "Kayıt ayarı kaydedildi"))
                await LoadOverviewAsync();
        };
        Body.Children.Add(Card(signups));

        Body.Children.Add(Section("Sürümler"));
        var aMin = Field("Android en düşük", S(a, "android_min_version"));
        var aLatest = Field("Android en yeni", S(a, "android_latest_version"));
        var aUrl = Field("Android güncelleme bağlantısı (https)", S(a, "android_update_url"));
        var wMin = Field("Windows en düşük", S(a, "windows_min_version"));
        var wLatest = Field("Windows en yeni", S(a, "windows_latest_version"));
        var wUrl = Field("Windows güncelleme bağlantısı (https)", S(a, "windows_update_url"));
        var msg = Field("Güncelleme mesajı", S(a, "update_message"), multi: true);
        var panel = new StackPanel { Spacing = 14 };
        panel.Children.Add(Pair(aMin, aLatest));
        panel.Children.Add(aUrl);
        panel.Children.Add(Pair(wMin, wLatest));
        panel.Children.Add(wUrl);
        panel.Children.Add(msg);
        panel.Children.Add(Sub("En düşükten eski sürümler güncellemeye zorlanır. En yeni sürümden eskiler yalnızca bir uyarı görür. Boş bırakılan alan kontrol edilmez."));
        var save = PrimaryButton("Kaydet");
        save.Click += async (_, _) =>
        {
            if (await PostAsync("/v1/admin/app", new Dictionary<string, object?>
            {
                ["android_min_version"] = aMin.Text.Trim(),
                ["android_latest_version"] = aLatest.Text.Trim(),
                ["android_update_url"] = aUrl.Text.Trim(),
                ["windows_min_version"] = wMin.Text.Trim(),
                ["windows_latest_version"] = wLatest.Text.Trim(),
                ["windows_update_url"] = wUrl.Text.Trim(),
                ["update_message"] = msg.Text.Trim(),
            }, "Uygulama ayarları kaydedildi"))
                await LoadOverviewAsync();
        };
        panel.Children.Add(save);
        Body.Children.Add(Card(panel));
    }

    // ------------------------------------------------------------------------------
    // Ads
    // ------------------------------------------------------------------------------

    private void RenderAds()
    {
        var a = _overview?["ads"];
        Body.Children.Add(Section("Ödüllü video"));
        var on = new ToggleSwitch { Header = "Video izle ve kazan", IsOn = B(a, "enabled"), OnContent = "Uygulamada görünüyor", OffContent = "Gizli" };
        on.Toggled += async (_, _) =>
        {
            if (await PostAsync("/v1/admin/ads", new Dictionary<string, object?> { ["enabled"] = on.IsOn }, "Reklam ayarı kaydedildi"))
                await LoadOverviewAsync();
        };
        Body.Children.Add(Card(on));

        Body.Children.Add(Section("Kurallar"));
        var minutes = Number("Ödül (dakika)", L(a, "reward_minutes", 60), 1, 1440);
        var cap = Number("Günlük sınır", L(a, "daily_cap", 5), 1, 100);
        var watch = Number("En az izleme (saniye)", L(a, "min_watch_secs", 30), 5, 300);
        var click = Field("Tıklanınca açılacak adres (https)", S(a, "promo_click_url"));
        var rules = new StackPanel { Spacing = 14 };
        var nums = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 16 };
        nums.Children.Add(minutes);
        nums.Children.Add(cap);
        nums.Children.Add(watch);
        rules.Children.Add(nums);
        rules.Children.Add(click);
        Body.Children.Add(Card(rules));

        var list = a?["promo_videos"] is JsonArray arr ? arr.Select(v => v?.GetValue<string>() ?? "").Where(v => v.Length > 0).ToList() : new List<string>();
        Body.Children.Add(Section($"Videolar ({list.Count}) · sırayla gösterilir"));
        var vids = new StackPanel { Spacing = 10 };
        for (var i = 0; i < list.Count; i++)
        {
            var line = new Grid { ColumnSpacing = 12 };
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            line.Children.Add(IconChip("", "FnViolet"));
            var t = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            t.Children.Add(new TextBlock { Text = $"Reklam {i + 1}", Style = (Style)Application.Current.Resources["FnRowTitle"] });
            t.Children.Add(Sub(list[i][(list[i].LastIndexOf('/') + 1)..]));
            Grid.SetColumn(t, 1);
            line.Children.Add(t);
            vids.Children.Add(line);
        }
        var editor = Field("Video adresleri (her satıra bir https adresi)", string.Join("\r", list), multi: true);
        vids.Children.Add(editor);
        vids.Children.Add(Sub("Boş bırakırsan sunucudaki 5 reklam kullanılır."));
        var save = PrimaryButton("Kaydet");
        save.Click += async (_, _) =>
        {
            var urls = editor.Text.Split('\r', '\n').Select(x => x.Trim()).Where(x => x.Length > 0).ToArray();
            if (await PostAsync("/v1/admin/ads", new Dictionary<string, object?>
            {
                ["reward_minutes"] = (long)(double.IsNaN(minutes.Value) ? 60 : minutes.Value),
                ["daily_cap"] = (long)(double.IsNaN(cap.Value) ? 5 : cap.Value),
                ["min_watch_secs"] = (long)(double.IsNaN(watch.Value) ? 30 : watch.Value),
                ["promo_click_url"] = click.Text.Trim(),
                ["promo_videos"] = urls,
            }, "Reklam ayarları kaydedildi"))
                await LoadOverviewAsync();
        };
        vids.Children.Add(save);
        Body.Children.Add(Card(vids));
    }

    // ------------------------------------------------------------------------------
    // Announcement and maintenance
    // ------------------------------------------------------------------------------

    private void RenderNotice()
    {
        var s = _overview?["system"];
        Body.Children.Add(Section("Duyuru"));
        var aOn = new ToggleSwitch { Header = "Duyuruyu göster", IsOn = B(s, "announcement_enabled") };
        var level = new ComboBox { Header = "Önem", MinWidth = 160, ItemsSource = new[] { "Bilgi", "Uyarı", "Önemli" } };
        level.SelectedIndex = S(s, "announcement_level") switch { "warning" => 1, "critical" => 2, _ => 0 };
        var title = Field("Başlık", S(s, "announcement_title"));
        var text = Field("Metin", S(s, "announcement_body"), multi: true);
        var save = PrimaryButton("Duyuruyu kaydet");
        save.Click += async (_, _) =>
        {
            var lv = level.SelectedIndex switch { 1 => "warning", 2 => "critical", _ => "info" };
            if (await PostAsync("/v1/admin/announcement", new Dictionary<string, object?>
            {
                ["enabled"] = aOn.IsOn,
                ["title"] = title.Text.Trim(),
                ["body"] = text.Text.Trim(),
                ["level"] = lv,
            }, "Duyuru kaydedildi"))
                await LoadOverviewAsync();
        };
        var ann = new StackPanel { Spacing = 14 };
        var top = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 24 };
        top.Children.Add(aOn);
        top.Children.Add(level);
        ann.Children.Add(top);
        ann.Children.Add(title);
        ann.Children.Add(text);
        ann.Children.Add(save);
        Body.Children.Add(Card(ann));

        Body.Children.Add(Section("Bakım modu"));
        var mOn = new ToggleSwitch { Header = "Bakım modu", IsOn = B(s, "maintenance_enabled"), OnContent = "Yeni bağlantılar duruyor", OffContent = "Kapalı" };
        var mText = Field("Kullanıcıya gösterilecek mesaj", S(s, "maintenance_message"), multi: true);
        var mSave = PrimaryButton("Bakım ayarını kaydet");
        mSave.Click += async (_, _) =>
        {
            if (await PostAsync("/v1/admin/maintenance", new Dictionary<string, object?> { ["enabled"] = mOn.IsOn, ["message"] = mText.Text.Trim() },
                    mOn.IsOn ? "Bakım modu açıldı" : "Bakım modu kapatıldı"))
                await LoadOverviewAsync();
        };
        var maint = new StackPanel { Spacing = 14 };
        maint.Children.Add(mOn);
        maint.Children.Add(mText);
        maint.Children.Add(mSave);
        Body.Children.Add(Card(maint));
    }

    // ------------------------------------------------------------------------------
    // Building blocks
    // ------------------------------------------------------------------------------

    private void Show(string text, InfoBarSeverity severity)
    {
        Notice.Message = text;
        Notice.Severity = severity;
        Notice.IsOpen = true;
    }

    private static Border Card(UIElement child) => new()
    {
        Style = (Style)Application.Current.Resources["FnCard"],
        Child = child,
    };

    private static TextBlock Section(string text) => new()
    {
        Text = text,
        Style = (Style)Application.Current.Resources["FnSectionTitle"],
    };

    private static TextBlock Title(string text) => new()
    {
        Text = text,
        Style = (Style)Application.Current.Resources["FnRowTitle"],
    };

    private static TextBlock Sub(string text) => new()
    {
        Text = text,
        Style = (Style)Application.Current.Resources["FnRowSub"],
        TextWrapping = TextWrapping.Wrap,
    };

    private static FrameworkElement InfoRow(string glyph, string label, string value)
    {
        var line = new Grid { ColumnSpacing = 12, Padding = new Thickness(0, 9, 0, 9) };
        line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        line.Children.Add(new FontIcon { Glyph = glyph, FontSize = 15, Foreground = Res("FnText3") });
        var l = new TextBlock { Text = label, Foreground = Res("FnText"), FontSize = 14 };
        Grid.SetColumn(l, 1);
        line.Children.Add(l);
        var v = new TextBlock { Text = value, Foreground = Res("FnText2"), FontSize = 14, TextTrimming = TextTrimming.CharacterEllipsis };
        Grid.SetColumn(v, 2);
        line.Children.Add(v);
        return line;
    }

    private static Border IconChip(string glyph, string tint) => new()
    {
        Style = (Style)Application.Current.Resources["FnIconChip"],
        Background = Res(tint + "Soft", "FnGlassStrong"),
        Child = new FontIcon { Glyph = glyph, FontSize = 16, Foreground = Res(tint) },
    };

    private static Border Badge(string text, string tint) => new()
    {
        Background = Res(tint + "Soft", "FnGlassStrong"),
        CornerRadius = new CornerRadius(12),
        Padding = new Thickness(10, 4, 10, 4),
        VerticalAlignment = VerticalAlignment.Center,
        Child = new TextBlock { Text = text, FontSize = 12, FontWeight = FontWeights.SemiBold, Foreground = Res(tint) },
    };

    private static FrameworkElement Avatar(string email, bool paid, double size = 40)
    {
        var letter = email.Length > 0 ? char.ToUpperInvariant(email[0]).ToString() : "?";
        var circle = new Border
        {
            Width = size,
            Height = size,
            CornerRadius = new CornerRadius(size / 2),
            Background = paid ? (Brush)Application.Current.Resources["FnProGradient"] : Res("FnGlassStrong"),
            VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock
            {
                Text = letter,
                FontSize = size * 0.42,
                FontWeight = FontWeights.SemiBold,
                Foreground = paid ? new SolidColorBrush(Windows.UI.Color.FromArgb(0xFF, 0x04, 0x15, 0x0D)) : Res("FnText"),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
            },
        };
        return circle;
    }

    private static Button Chip(string label, bool on)
    {
        var b = new Button
        {
            Style = (Style)Application.Current.Resources[on ? "FnPrimaryButton" : "FnGlassButton"],
            Height = 34,
            Padding = new Thickness(14, 0, 14, 0),
            HorizontalAlignment = HorizontalAlignment.Left,
            FontSize = 13,
            Content = new TextBlock { Text = label, Margin = new Thickness(14, 0, 14, 0) },
        };
        Fx.Springy(b, 1.04f, 0.95f);
        return b;
    }

    private static Button PrimaryButton(string label)
    {
        var b = new Button
        {
            Style = (Style)Application.Current.Resources["FnPrimaryButton"],
            Content = label,
            MaxWidth = 320,
            HorizontalAlignment = HorizontalAlignment.Left,
            MinWidth = 220,
        };
        Fx.Springy(b, 1.02f, 0.97f);
        return b;
    }

    private static Button SmallButton(string label, bool danger)
    {
        var b = new Button
        {
            Style = (Style)Application.Current.Resources["FnGlassButton"],
            Height = 36,
            MinWidth = 96,
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Center,
            Content = new TextBlock { Text = label, Margin = new Thickness(14, 0, 14, 0) },
        };
        if (danger) b.Foreground = Res("FnDanger");
        Fx.Springy(b, 1.04f, 0.95f);
        return b;
    }

    private static TextBox Field(string header, string value, bool multi = false) => new()
    {
        Header = header,
        Text = value,
        CornerRadius = new CornerRadius(12),
        AcceptsReturn = multi,
        TextWrapping = multi ? TextWrapping.Wrap : TextWrapping.NoWrap,
        MinHeight = multi ? 84 : 0,
    };

    private static NumberBox Number(string header, long value, double min, double max) => new()
    {
        Header = header,
        Value = value,
        Minimum = min,
        Maximum = max,
        MinWidth = 170,
        SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact,
    };

    private static Grid Pair(FrameworkElement left, FrameworkElement right)
    {
        var g = new Grid { ColumnSpacing = 14 };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.Children.Add(left);
        Grid.SetColumn(right, 1);
        g.Children.Add(right);
        return g;
    }

    private static Brush Res(string key, string fallback = "FnText") =>
        Application.Current.Resources.TryGetValue(key, out var v) && v is Brush b ? b
        : Application.Current.Resources.TryGetValue(fallback, out var f) && f is Brush fb ? fb : new SolidColorBrush();

    private static string S(JsonNode? n, string key) =>
        n?[key] is JsonValue v && v.GetValueKind() == JsonValueKind.String ? v.GetValue<string>() : "";

    private static bool B(JsonNode? n, string key) => n?[key]?.GetValueKind() == JsonValueKind.True;

    private static long L(JsonNode? n, string key, long fallback = 0) =>
        n?[key] is JsonValue v && v.TryGetValue<long>(out var x) ? x
        : n?[key] is JsonValue d && d.TryGetValue<double>(out var y) ? (long)y : fallback;

    private static int I(JsonNode? n, string key) => (int)L(n, key);

    private static string TierLabel(JsonNode u) =>
        B(u, "is_superadmin") ? "Sahip" : S(u, "tier") switch { "max" => "Max", "pro" => "Pro", _ => "Ücretsiz" };

    private static string Date(long secs) =>
        secs <= 0 ? "—" : DateTimeOffset.FromUnixTimeSeconds(secs).ToLocalTime().ToString("g");

    private static string Uptime(long secs)
    {
        var d = secs / 86_400;
        var h = secs % 86_400 / 3600;
        var m = secs % 3600 / 60;
        return d > 0 ? $"{d} gün {h} sa" : h > 0 ? $"{h} sa {m} dk" : $"{m} dk";
    }
}

/// <summary>Made-up numbers for screenshots (<c>--admin-preview</c>); nothing is sent anywhere.</summary>
internal static class AdminPreviewData
{
    public static JsonNode? For(string path)
    {
        if (path.StartsWith("/v1/admin/overview", StringComparison.Ordinal))
            return JsonNode.Parse("""
            {"users":{"total_users":1284,"free_users":1093,"pro_users":176,"max_users":15,"banned_users":3,"google_users":1140,"email_users":144,
             "totp_users":212,"passkey_users":64,"new_24h":37,"new_7d":214,"signed_in_devices":1702,"android_devices":1488,"windows_devices":214,
             "active_24h_devices":903,"ads_claims_today":418,"signups_14d":[12,18,9,22,31,27,19,24,35,41,28,33,29,37]},
             "server":{"uptime_secs":502113,"memory_rss_mb":148,"active_sessions":356,"active_devices":356,"accepted_conns":99120,"xray":true},
             "system":{"maintenance_enabled":false,"maintenance_message":"","announcement_enabled":true,"announcement_title":"Yeni sürüm",
             "announcement_body":"Windows uygulaması yayında.","announcement_level":"info"},
             "app":{"android_min_version":"1.0.0","android_latest_version":"1.0.0","windows_min_version":"","windows_latest_version":"1.0.0",
             "update_message":"","android_update_url":"","windows_update_url":"","signups_disabled":false},
             "ads":{"enabled":true,"provider":"promo","promo_video_url":"https://example.invalid/promo/reklam-1.mp4",
             "promo_videos":["https://example.invalid/promo/reklam-1.mp4","https://example.invalid/promo/reklam-2.mp4","https://example.invalid/promo/reklam-3.mp4",
             "https://example.invalid/promo/reklam-4.mp4","https://example.invalid/promo/reklam-5.mp4"],"promo_click_url":"","admob_unit_id":"",
             "reward_minutes":60,"daily_cap":5,"min_watch_secs":30}}
            """);
        if (path.StartsWith("/v1/admin/users", StringComparison.Ordinal))
            return JsonNode.Parse("""
            {"count":4,"users":[
             {"id":1,"email":"owner@example.invalid","tier":"max","is_superadmin":true,"is_admin":true,"devices":3,"totp_enabled":true,"google":true},
             {"id":2,"email":"ayse@example.invalid","username":"ayse","tier":"pro","devices":2,"google":true},
             {"id":3,"email":"mehmet@example.invalid","tier":"free","devices":1,"google":true,"totp_enabled":true},
             {"id":4,"email":"spam@example.invalid","tier":"free","devices":0,"banned":true,"ban_reason":"Kötüye kullanım"}]}
            """);
        if (path.StartsWith("/v1/admin/user?", StringComparison.Ordinal))
            return JsonNode.Parse("""
            {"ok":true,"user":{"id":2,"email":"ayse@example.invalid","username":"ayse","tier":"pro","expires_at":1798761600,"created_at":1765500000,
             "google":true,"has_password":false,"passkeys":1,"totp_enabled":false,"ads_today":2,"devices":2},
             "sessions":[{"id":"a1","name":"Samsung Galaxy S25","created_at":1765500000,"last_seen":1765630000},
                         {"id":"b2","name":"MASAUSTU · Windows","created_at":1765600000,"last_seen":1765631000}],
             "passkey_list":[]}
            """);
        return new JsonObject();
    }
}
