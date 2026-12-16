#!/usr/bin/env python3
"""Design checks for the Freedom Network apps (Android and Windows). Runs in CI on every build.

What it checks, so a broken icon or an unreadable colour never reaches a build:
  1. icons:     every icon in Design/icons.json parses, stays inside the 24-unit grid, and is stored
                in absolute form (a joined path that starts with a relative move draws in the wrong
                place, which is how three Android icons once lost their check mark, cross and arrow).
  2. sync:      the generated Android (Icons.kt) and Windows (FnIcons.cs) icon tables match the JSON.
  3. names:     every icon name the screens ask for exists (an unknown name silently drew an "x").
  4. glyphs:    the Windows app draws no Segoe font glyphs any more, so both apps share one icon set.
  5. resources: every Fn* theme resource the Windows screens use exists in both the dark and light theme.
  6. contrast:  text and accent colours reach WCAG AA (4.5:1) on the page background, both themes, both apps.

Usage:
  python3 .github/ci/ui_check.py            check only (exit 1 on any problem)
  python3 .github/ci/ui_check.py --write    regenerate Icons.kt and FnIcons.cs from Design/icons.json
  python3 .github/ci/ui_check.py --sheet icons.png   also draw every icon on a contact sheet (needs Pillow)
"""
import json
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ICONS_JSON = ROOT / "Design" / "icons.json"
KOTLIN_DIR = ROOT / "Android" / "Source" / "Main" / "Kotlin"
KOTLIN_OUT = KOTLIN_DIR / "Icons.kt"
WIN_DIR = ROOT / "Windows" / "WinUI"
CS_OUT = WIN_DIR / "Controls" / "FnIcons.cs"
APP_XAML = WIN_DIR / "App.xaml"
REDESIGN_KT = KOTLIN_DIR / "Redesign.kt"

problems: list[str] = []


def fail(msg: str) -> None:
    if msg not in problems:
        problems.append(msg)


# ---------------------------------------------------------------------------------------------
# SVG path parsing (the subset Lucide uses, which is also what Android's PathParser and XAML's
# path markup accept).
# ---------------------------------------------------------------------------------------------
TOK = re.compile(r"[MmLlHhVvCcSsQqAaZz]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")


def parse(d: str):
    t = TOK.findall(d)
    if "".join(t).replace(" ", "") != re.sub(r"[\s,]", "", d):
        raise ValueError("unexpected characters")
    i = 0
    out = []
    cx = cy = sx = sy = 0.0
    cmd = None
    lastc = None
    first = True

    def num():
        nonlocal i
        v = float(t[i])
        i += 1
        return v

    def flag():
        nonlocal i
        s = t[i]
        if len(s) > 1 and s[0] in "01":
            t[i] = s[1:]
            return float(s[0])
        i += 1
        return float(s)

    while i < len(t):
        if t[i].isalpha():
            cmd = t[i]
            i += 1
            if cmd in "Zz":
                out.append(("Z",))
                cx, cy = sx, sy
                lastc = None
                continue
        elif cmd is None:
            raise ValueError("path must start with a command")
        rel = cmd.islower()
        c = cmd.upper()
        if c == "M":
            x, y = num(), num()
            if rel and not first:
                x += cx
                y += cy
            cx, cy, sx, sy = x, y, x, y
            out.append(("M", x, y))
            cmd = "l" if rel else "L"
            lastc = None
        elif c == "L":
            x, y = num(), num()
            if rel:
                x += cx
                y += cy
            out.append(("L", x, y))
            cx, cy = x, y
            lastc = None
        elif c == "H":
            x = num()
            x = x + cx if rel else x
            out.append(("L", x, cy))
            cx = x
            lastc = None
        elif c == "V":
            y = num()
            y = y + cy if rel else y
            out.append(("L", cx, y))
            cy = y
            lastc = None
        elif c == "C":
            v = [num() for _ in range(6)]
            if rel:
                v = [v[k] + (cx if k % 2 == 0 else cy) for k in range(6)]
            out.append(("C", *v))
            lastc = (v[2], v[3])
            cx, cy = v[4], v[5]
        elif c == "S":
            v = [num() for _ in range(4)]
            if rel:
                v = [v[k] + (cx if k % 2 == 0 else cy) for k in range(4)]
            x1, y1 = (2 * cx - lastc[0], 2 * cy - lastc[1]) if lastc else (cx, cy)
            out.append(("C", x1, y1, *v))
            lastc = (v[0], v[1])
            cx, cy = v[2], v[3]
        elif c == "Q":
            v = [num() for _ in range(4)]
            if rel:
                v = [v[k] + (cx if k % 2 == 0 else cy) for k in range(4)]
            qx, qy, x, y = v
            out.append(("C", cx + 2 / 3 * (qx - cx), cy + 2 / 3 * (qy - cy), x + 2 / 3 * (qx - x), y + 2 / 3 * (qy - y), x, y))
            lastc = None
            cx, cy = x, y
        elif c == "A":
            rx, ry, rot = num(), num(), num()
            laf = flag()
            sf = flag()
            x, y = num(), num()
            if rel:
                x += cx
                y += cy
            out.append(("A", abs(rx), abs(ry), rot, laf, sf, x, y))
            cx, cy = x, y
            lastc = None
        else:
            raise ValueError("unsupported command " + cmd)
        first = False
    if not out or out[0][0] != "M":
        raise ValueError("path must start with a move")
    return out


def fmt(v: float) -> str:
    s = ("%.3f" % v).rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def normalise(d: str) -> str:
    parts = []
    for s in parse(d):
        if s[0] == "Z":
            parts.append("Z")
        elif s[0] == "A":
            rx, ry, rot, laf, sf, x, y = s[1:]
            parts.append("A %s %s %s %d %d %s %s" % (fmt(rx), fmt(ry), fmt(rot), laf, sf, fmt(x), fmt(y)))
        else:
            parts.append(s[0] + " " + " ".join(fmt(v) for v in s[1:]))
    return " ".join(parts)


def arc_to_cubic(x1, y1, rx, ry, phi, fa, fs, x2, y2):
    if rx == 0 or ry == 0:
        return [(x1, y1, x2, y2, x2, y2)]
    phi = math.radians(phi)
    cp, sp = math.cos(phi), math.sin(phi)
    dx, dy = (x1 - x2) / 2, (y1 - y2) / 2
    x1p = cp * dx + sp * dy
    y1p = -sp * dx + cp * dy
    lam = x1p ** 2 / rx ** 2 + y1p ** 2 / ry ** 2
    if lam > 1:
        rx *= math.sqrt(lam)
        ry *= math.sqrt(lam)
    num = rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p
    den = rx * rx * y1p * y1p + ry * ry * x1p * x1p
    co = math.sqrt(max(0.0, num / den)) if den else 0.0
    if fa == fs:
        co = -co
    cxp = co * rx * y1p / ry
    cyp = -co * ry * x1p / rx
    cx = cp * cxp - sp * cyp + (x1 + x2) / 2
    cy = sp * cxp + cp * cyp + (y1 + y2) / 2

    def ang(ux, uy, vx, vy):
        return math.atan2(ux * vy - uy * vx, ux * vx + uy * vy)

    t1 = ang(1, 0, (x1p - cxp) / rx, (y1p - cyp) / ry)
    dt = ang((x1p - cxp) / rx, (y1p - cyp) / ry, (-x1p - cxp) / rx, (-y1p - cyp) / ry)
    if not fs and dt > 0:
        dt -= 2 * math.pi
    elif fs and dt < 0:
        dt += 2 * math.pi
    n = max(1, int(math.ceil(abs(dt) / (math.pi / 2))))
    step = dt / n
    res = []
    for k in range(n):
        a1 = t1 + k * step
        a2 = a1 + step
        al = 4 / 3 * math.tan(step / 4)

        def pt(a):
            return (cx + rx * math.cos(a) * cp - ry * math.sin(a) * sp, cy + rx * math.cos(a) * sp + ry * math.sin(a) * cp)

        def dv(a):
            return (-rx * math.sin(a) * cp - ry * math.cos(a) * sp, -rx * math.sin(a) * sp + ry * math.cos(a) * cp)

        p1, p2 = pt(a1), pt(a2)
        d1, d2 = dv(a1), dv(a2)
        res.append((p1[0] + al * d1[0], p1[1] + al * d1[1], p2[0] - al * d2[0], p2[1] - al * d2[1], p2[0], p2[1]))
    return res


def polylines(d: str):
    lines = []
    cur = None
    cx = cy = sx = sy = 0.0
    for s in parse(d):
        if s[0] == "M":
            cur = [(s[1], s[2])]
            lines.append(cur)
            cx, cy = sx, sy = s[1], s[2]
        elif s[0] == "L":
            cur.append((s[1], s[2]))
            cx, cy = s[1], s[2]
        elif s[0] in "CA":
            cubics = [s[1:]] if s[0] == "C" else arc_to_cubic(cx, cy, *s[1:])
            for (x1, y1, x2, y2, x, y) in cubics:
                for k in range(1, 17):
                    u = k / 16
                    v = 1 - u
                    cur.append((v ** 3 * cx + 3 * v * v * u * x1 + 3 * v * u * u * x2 + u ** 3 * x,
                                v ** 3 * cy + 3 * v * v * u * y1 + 3 * v * u * u * y2 + u ** 3 * y))
                cx, cy = x, y
        elif s[0] == "Z":
            cur.append((sx, sy))
            cx, cy = sx, sy
    return lines


def bbox(d: str):
    pts = [p for pl in polylines(d) for p in pl]
    return min(p[0] for p in pts), min(p[1] for p in pts), max(p[0] for p in pts), max(p[1] for p in pts)


# ---------------------------------------------------------------------------------------------
# 1. Icons
# ---------------------------------------------------------------------------------------------
def load_icons() -> dict[str, str]:
    data = json.loads(ICONS_JSON.read_text(encoding="utf-8"))
    icons = data["icons"]
    for name, d in icons.items():
        if not re.fullmatch(r"[a-z][a-z0-9]*", name):
            fail(f"icons: name '{name}' must be lower-case letters and digits")
        try:
            x0, y0, x1, y1 = bbox(d)
        except Exception as e:  # noqa: BLE001
            fail(f"icons: '{name}' does not parse: {e}")
            continue
        # Lucide keeps a 1-unit margin; anything outside 0.5..23.5 is clipped or misplaced.
        if x0 < 0.5 or y0 < 0.5 or x1 > 23.5 or y1 > 23.5:
            fail(f"icons: '{name}' leaves the 24-unit grid: x {x0:.1f}..{x1:.1f}, y {y0:.1f}..{y1:.1f}")
        if d != normalise(d):
            fail(f"icons: '{name}' is not in absolute form; run ui_check.py --write after fixing Design/icons.json")
        if re.search(r"[a-z]", d):
            fail(f"icons: '{name}' uses a relative command")
    return icons


# ---------------------------------------------------------------------------------------------
# 2. Generated tables
# ---------------------------------------------------------------------------------------------
def kotlin_source(icons: dict[str, str]) -> str:
    rows = "\n".join(f'        "{n}" to "{d}",' for n, d in icons.items())
    return (
        "// Generated by .github/ci/ui_check.py from Design/icons.json. Do not edit by hand:\n"
        "// change Design/icons.json and run `python3 .github/ci/ui_check.py --write`.\n"
        "// Line icons: Lucide (ISC licence, lucide.dev), one absolute path each on a 24-unit grid.\n"
        "// The Windows app draws the same table (Windows/WinUI/Controls/FnIcons.cs).\n\n"
        "package com.freedom.network\n\n"
        "internal object FIconSet {\n"
        "    val paths: Map<String, String> = mapOf(\n"
        f"{rows}\n"
        "    )\n"
        "}\n"
    )


def cs_source(icons: dict[str, str]) -> str:
    rows = "\n".join(f'        ["{n}"] = "{d}",' for n, d in icons.items())
    return (
        "// Generated by .github/ci/ui_check.py from Design/icons.json. Do not edit by hand:\n"
        "// change Design/icons.json and run `python3 .github/ci/ui_check.py --write`.\n"
        "// Line icons: Lucide (ISC licence, lucide.dev), one absolute path each on a 24-unit grid.\n"
        "// The Android app draws the same table (Android/Source/Main/Kotlin/Icons.kt).\n\n"
        "namespace FreedomNetwork.Controls;\n\n"
        "internal static partial class FnIcons\n"
        "{\n"
        "    public static readonly IReadOnlyDictionary<string, string> Paths = new Dictionary<string, string>(StringComparer.Ordinal)\n"
        "    {\n"
        f"{rows}\n"
        "    };\n"
        "}\n"
    )


def check_sync(icons: dict[str, str], write: bool) -> None:
    for path, text in ((KOTLIN_OUT, kotlin_source(icons)), (CS_OUT, cs_source(icons))):
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {path.relative_to(ROOT)}")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            fail(f"sync: {path.relative_to(ROOT)} is out of date; run ui_check.py --write")
    if "IconPaths" in REDESIGN_KT.read_text(encoding="utf-8").split("FIconSet")[0] and \
            re.search(r"val IconPaths\s*:", REDESIGN_KT.read_text(encoding="utf-8")):
        fail("sync: Redesign.kt still has its own IconPaths table; it must read FIconSet.paths")


# ---------------------------------------------------------------------------------------------
# 3 + 4. Names the screens use, and no font glyphs on Windows
# ---------------------------------------------------------------------------------------------
KOTLIN_PATTERNS = [
    r'\bFIcon\(\s*(?:name\s*=\s*)?"([a-z0-9]+)"',
    r'\bFIcon\(\s*(?:name\s*=\s*)?if\s*\([^)]*\)\s*"([a-z0-9]+)"\s*else\s*"([a-z0-9]+)"',
    r'\b(?:icon|leadingIcon|trailingIcon)\s*=\s*"([a-z0-9]+)"',
    r'\b(?:icon|leadingIcon)\s*=\s*if\s*\([^)]*\)\s*"([a-z0-9]+)"\s*else\s*"([a-z0-9]+)"',
    r'\bLegalHighlight\(\s*"([a-z0-9]+)"',
    r'\bNavItem\([^,()]+,\s*"([a-z0-9]+)"',
    r'\bBadge\([^,()]+,\s*if\s*\([^)]*\)\s*"([a-z0-9]+)"\s*else\s*"([a-z0-9]+)"',
    r'\bStatCell\(\s*icon\s*=\s*"([a-z0-9]+)"',
]

WIN_PATTERNS = [
    r'<ui:FnIcon\b[^>]*?\bIcon="([a-z0-9]+)"',
    r'\bFnIcons\.Make\(\s*"([a-z0-9]+)"',
    r'\bIcon\s*=\s*"([a-z0-9]+)"',
    r'\bIconChip\(\s*"([a-z0-9]+)"',
    r'\bInfoRow\(\s*"([a-z0-9]+)"',
    r'\bActionRow\(\s*"([a-z0-9]+)"',
    r'\bFnIcons\.Make\(\s*[^,()]+\?\s*"([a-z0-9]+)"\s*:\s*"([a-z0-9]+)"',
]


def check_names(icons: dict[str, str]) -> dict[str, int]:
    used: dict[str, int] = {}

    def scan(files, patterns, where):
        for f in files:
            text = f.read_text(encoding="utf-8")
            for pat in patterns:
                for m in re.finditer(pat, text, re.S):
                    for name in m.groups():
                        if not name:
                            continue
                        used[name] = used.get(name, 0) + 1
                        if name not in icons:
                            line = text[: m.start()].count("\n") + 1
                            fail(f"names: {where} {f.relative_to(ROOT)}:{line} asks for unknown icon '{name}'")

    scan(sorted(KOTLIN_DIR.glob("*.kt")), KOTLIN_PATTERNS, "Android")
    win_files = sorted(WIN_DIR.rglob("*.xaml")) + sorted(WIN_DIR.rglob("*.cs"))
    win_files = [f for f in win_files if "/obj/" not in str(f) and "/bin/" not in str(f)]
    scan(win_files, WIN_PATTERNS, "Windows")

    for f in win_files:
        text = f.read_text(encoding="utf-8")
        for m in re.finditer(r"<FontIcon\b|new FontIcon\b|Glyph\s*=|&#xE[0-9A-Fa-f]{3};|[-]", text):
            line = text[: m.start()].count("\n") + 1
            fail(f"glyphs: {f.relative_to(ROOT)}:{line} still uses a Segoe font glyph; use FnIcon so Windows matches Android")
    if len(used) < 10:
        fail(f"names: found only {len(used)} icon names in the screens; the patterns in ui_check.py are probably stale")
    return used


# ---------------------------------------------------------------------------------------------
# 5. Windows theme resources
# ---------------------------------------------------------------------------------------------
def theme_dicts():
    xaml = APP_XAML.read_text(encoding="utf-8")
    themes = {}
    for key in ("Dark", "Light"):
        m = re.search(r'<ResourceDictionary x:Key="%s">(.*?)</ResourceDictionary>' % key, xaml, re.S)
        if not m:
            fail(f"resources: App.xaml has no {key} theme dictionary")
            continue
        vals = {}
        for k, a, b in re.findall(r'x:Key="(Fn[A-Za-z0-9]+)"(?:\s+Color="#([0-9A-Fa-f]{8})")?\s*/?>(?:#([0-9A-Fa-f]{8})<)?', m.group(1)):
            vals[k] = a or b
        themes[key] = vals
    rest = re.sub(r"<ResourceDictionary.ThemeDictionaries>.*?</ResourceDictionary.ThemeDictionaries>", "", xaml, flags=re.S)
    shared = set(re.findall(r'x:Key="(Fn[A-Za-z0-9]+)"', rest))
    return themes, shared


def check_resources(themes, shared) -> None:
    if set(themes.get("Dark", {})) != set(themes.get("Light", {})):
        diff = set(themes.get("Dark", {})) ^ set(themes.get("Light", {}))
        fail(f"resources: dark and light themes differ in keys: {sorted(diff)}")
    known = set(themes.get("Dark", {})) | shared
    # Styles a page keeps in its own resources count too.
    for f in WIN_DIR.rglob("*.xaml"):
        if f != APP_XAML:
            known |= set(re.findall(r'x:Key="(Fn[A-Za-z0-9]+)"', f.read_text(encoding="utf-8")))
    for f in sorted(WIN_DIR.rglob("*.xaml")) + sorted(WIN_DIR.rglob("*.cs")):
        if "/obj/" in str(f) or "/bin/" in str(f):
            continue
        text = f.read_text(encoding="utf-8")
        refs = re.findall(r"\{(?:ThemeResource|StaticResource) (Fn[A-Za-z0-9]+)\}", text)
        refs += re.findall(r'\b(?:Res|Brush)\(\s*"(Fn[A-Za-z0-9]+)"', text)
        for r in refs:
            if r not in known:
                fail(f"resources: {f.relative_to(ROOT)} uses '{r}', which App.xaml does not define")


# ---------------------------------------------------------------------------------------------
# 6. Contrast
# ---------------------------------------------------------------------------------------------
def luminance(hex6: str) -> float:
    c = [int(hex6[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def ratio(a: str, b: str) -> float:
    la, lb = luminance(a), luminance(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


AA = 4.5


def check_contrast(themes) -> list[str]:
    report = []
    for theme, keys in themes.items():
        bg = (keys.get("FnBg") or "")[-6:]
        for k in ("FnText", "FnText2", "FnText3", "FnAccent", "FnTeal", "FnViolet", "FnWarn", "FnDanger"):
            v = (keys.get(k) or "")[-6:]
            if not v or not bg:
                fail(f"contrast: Windows {theme} is missing {k} or FnBg")
                continue
            r = ratio(v, bg)
            report.append(f"Windows {theme:5s} {k:9s} {r:5.2f}")
            if r < AA:
                fail(f"contrast: Windows {theme} {k} #{v} on #{bg} is {r:.2f}:1, below {AA}:1")
        acc, ink = (keys.get("FnAccent") or "")[-6:], (keys.get("FnAccentInk") or "")[-6:]
        if acc and ink and ratio(acc, ink) < AA:
            fail(f"contrast: Windows {theme} FnAccentInk on FnAccent is {ratio(acc, ink):.2f}:1")

    kt = REDESIGN_KT.read_text(encoding="utf-8")
    for name in ("FreedomDarkPalette", "FreedomLightPalette"):
        m = re.search(r"val %s = FreedomPalette\((.*?)\n\)" % name, kt, re.S)
        if not m:
            fail(f"contrast: {name} not found in Redesign.kt")
            continue
        vals = {k: v[-6:] for k, v in re.findall(r"(\w+) = Color\(0x([0-9A-Fa-f]{8})\)", m.group(1))}
        bg = vals.get("bg")
        for k in ("text", "text2", "text3", "accent", "warn", "danger"):
            r = ratio(vals[k], bg)
            report.append(f"Android {name[7:-7]:5s} {k:9s} {r:5.2f}")
            if r < AA:
                fail(f"contrast: Android {name} {k} #{vals[k]} on #{bg} is {r:.2f}:1, below {AA}:1")
        if ratio(vals["accent"], vals["accentInk"]) < AA:
            fail(f"contrast: Android {name} accentInk on accent is {ratio(vals['accent'], vals['accentInk']):.2f}:1")
    return report


# ---------------------------------------------------------------------------------------------
# Contact sheet
# ---------------------------------------------------------------------------------------------
def draw_sheet(icons: dict[str, str], used: dict[str, int], out: str) -> None:
    from PIL import Image, ImageDraw

    def render(d, px, stroke, fg, bg):
        ss = 4
        size = px * ss
        k = size / 24.0
        img = Image.new("RGB", (size, size), bg)
        dr = ImageDraw.Draw(img)
        w = stroke * k
        r = w / 2
        for pl in polylines(d):
            pts = [(x * k, y * k) for x, y in pl]
            if len(pts) > 1:
                dr.line(pts, fill=fg, width=max(1, int(round(w))), joint="curve")
            for (x, y) in pts:
                dr.ellipse([x - r, y - r, x + r, y + r], fill=fg)
        return img.resize((px, px), Image.LANCZOS)

    names = list(icons)
    cols = 8
    cw, chh = 150, 112
    rows = (len(names) + cols - 1) // cols
    sheet = Image.new("RGB", (cols * cw, rows * chh), (14, 15, 17))
    dr = ImageDraw.Draw(sheet)
    for i, n in enumerate(names):
        x, y = (i % cols) * cw, (i // cols) * chh
        sheet.paste(render(icons[n], 64, 1.7, (243, 243, 241), (14, 15, 17)), (x + 8, y + 8))
        sheet.paste(render(icons[n], 24, 1.7, (243, 243, 241), (14, 15, 17)), (x + 84, y + 8))
        sheet.paste(render(icons[n], 24, 1.7, (17, 18, 19), (245, 245, 242)), (x + 84, y + 40))
        dr.text((x + 8, y + 80), f"{n} ({used.get(n, 0)})", fill=(161, 165, 173))
    sheet.save(out)
    print(f"contact sheet: {out}")


def main() -> int:
    write = "--write" in sys.argv
    sheet = sys.argv[sys.argv.index("--sheet") + 1] if "--sheet" in sys.argv else None
    icons = load_icons()
    check_sync(icons, write)
    used = check_names(icons)
    themes, shared = theme_dicts()
    check_resources(themes, shared)
    report = check_contrast(themes)
    if sheet:
        draw_sheet(icons, used, sheet)
    print(f"icons: {len(icons)} in the set, {len(used)} used by the screens ({sum(used.values())} places)")
    unused = sorted(set(icons) - set(used))
    if unused:
        print("icons not used yet: " + ", ".join(unused))
    print("\n".join(report))
    if problems:
        print(f"\n{len(problems)} problem(s):")
        for p in problems:
            print("  - " + p)
        return 1
    print("\nui_check: all design checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
