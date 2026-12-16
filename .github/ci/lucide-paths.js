// Prints Lucide icons (ISC licence) as single SVG path strings on a 24-unit grid, for the
// Android app's line icons (Redesign.kt IconPaths). Usage: node lucide-paths.js <icons dir> name=lucide-name ...
const fs = require("fs");
const path = require("path");
const dir = process.argv[2];
const num = (v) => parseFloat(v || "0");
const attrs = (tag) => {
  const o = {};
  for (const m of tag.matchAll(/([a-zA-Z0-9-]+)="([^"]*)"/g)) o[m[1]] = m[2];
  return o;
};
const f = (n) => +n.toFixed(3);
function toPath(name, a) {
  switch (name) {
    case "path": return a.d;
    case "line": return `M${a.x1} ${a.y1}L${a.x2} ${a.y2}`;
    case "polyline":
    case "polygon": {
      const p = a.points.trim().split(/[\s,]+/).map(Number);
      let d = `M${p[0]} ${p[1]}`;
      for (let i = 2; i < p.length; i += 2) d += `L${p[i]} ${p[i + 1]}`;
      return name === "polygon" ? d + "Z" : d;
    }
    case "circle": {
      const cx = num(a.cx), cy = num(a.cy), r = num(a.r);
      return `M${f(cx - r)} ${cy}a${r} ${r} 0 1 0 ${f(2 * r)} 0a${r} ${r} 0 1 0 ${f(-2 * r)} 0`;
    }
    case "ellipse": {
      const cx = num(a.cx), cy = num(a.cy), rx = num(a.rx), ry = num(a.ry);
      return `M${f(cx - rx)} ${cy}a${rx} ${ry} 0 1 0 ${f(2 * rx)} 0a${rx} ${ry} 0 1 0 ${f(-2 * rx)} 0`;
    }
    case "rect": {
      const x = num(a.x), y = num(a.y), w = num(a.width), h = num(a.height);
      const r = Math.min(num(a.rx || a.ry), w / 2, h / 2);
      if (!r) return `M${x} ${y}h${w}v${h}h${-w}Z`;
      return `M${f(x + r)} ${y}h${f(w - 2 * r)}a${r} ${r} 0 0 1 ${r} ${r}v${f(h - 2 * r)}a${r} ${r} 0 0 1 ${-r} ${r}` +
        `h${f(-(w - 2 * r))}a${r} ${r} 0 0 1 ${-r} ${-r}v${f(-(h - 2 * r))}a${r} ${r} 0 0 1 ${r} ${-r}Z`;
    }
  }
  throw new Error("unknown element " + name);
}
// A path that starts with a relative "m" starts at the origin, and the pairs after it are relative
// lines. Joined after another path it would be relative to that path's end, so make the move
// absolute and keep the pairs after it relative with an explicit "l".
function absoluteStart(d) {
  const t = d.trim().match(/[a-zA-Z]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?/g) || [];
  if (t[0] !== "m") return d.trim();
  const rest = t.slice(3);
  const pairs = rest.length > 0 && !/[a-zA-Z]/.test(rest[0]) ? ["l"] : [];
  return [`M${t[1]} ${t[2]}`, ...pairs, ...rest].join(" ");
}
for (const pair of process.argv.slice(3)) {
  const [ours, theirs] = pair.split("=");
  const file = path.join(dir, theirs + ".svg");
  if (!fs.existsSync(file)) { console.log(`MISSING ${ours} ${theirs}`); continue; }
  const svg = fs.readFileSync(file, "utf8");
  const body = svg.replace(/<svg[^>]*>/, "").replace(/<\/svg>/, "");
  const parts = [];
  for (const m of body.matchAll(/<(path|line|polyline|polygon|circle|ellipse|rect)\b([^>]*)\/?>/g)) parts.push(toPath(m[1], attrs(m[2])));
  // Each element is its own path in the SVG, so a leading relative "m" starts at the origin.
  // Joined into one path it would be relative to the previous point: make it absolute.
  console.log(`ICON ${ours} ${parts.map(absoluteStart).join(" ")}`);
  console.log(`PARTS ${ours} ${parts.map((d) => d.trim()).join(" | ")}`);
}
