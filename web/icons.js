"use strict";

// Icon set for the dvool UI: 24×24 grid, 1.8 stroke, round ends, colour from
// currentColor. A tool picks its icon by name in the registry (main.go,
// Tool.Icon); unknown or missing names fall back to "tool".
const ICONS = {
  // logo mark: the two "o"s in dvool
  logo: '<circle cx="8.5" cy="12" r="4.5"/><circle cx="15.5" cy="12" r="4.5"/>',
  home: '<path d="M3 11 12 4l9 7"/><path d="M5 9.5V20h14V9.5"/><path d="M10 20v-5h4v5"/>',
  // certificate with seal (cerxplorer)
  cert: '<path d="M12 16H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v8a2 2 0 0 1-1 1.7"/>' +
    '<path d="M7 8h8M7 11h4"/><circle cx="17" cy="13" r="2.6"/><path d="m15.6 15.2-.9 4.8 2.3-1.2 2.3 1.2-.9-4.8"/>',
  // globe with a padlock (sslxplorer)
  "globe-lock": '<path d="M20.9 11A9 9 0 1 0 11 20.9"/><path d="M3.5 9h17M3.5 15H11"/>' +
    '<path d="M12 3a14 14 0 0 0 0 18M12 3a14 14 0 0 1 3.9 8"/>' +
    '<rect x="14" y="16" width="7" height="5" rx="1"/><path d="M15.5 16v-1.5a2 2 0 0 1 4 0V16"/>',
  // default for a tool with no icon yet
  tool: '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M7 9h10M7 12h6"/><path d="M9 20h6"/>',

  // actions
  run: '<path d="M8 5.5v13l10.5-6.5z"/>',
  clear: '<path d="M6 6l12 12M18 6 6 18"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  drop: '<path d="M12 4v11M7 10l5 5 5-5"/><path d="M4 15v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>',
  download: '<path d="M12 4v11"/><path d="m7 10 5 5 5-5"/><path d="M5 20h14"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
  chevron: '<path d="m9 6 6 6-6 6"/>',
  detect: '<circle cx="11" cy="11" r="6"/><path d="m20 20-4.5-4.5"/>',

  // status and results
  ok: '<circle cx="12" cy="12" r="9"/><path d="m8 12.5 2.8 2.8L16 9.5"/>',
  warn: '<path d="M10.3 4.3 2.6 18a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 4.3a2 2 0 0 0-3.4 0z"/><path d="M12 10v4M12 17.5h.01"/>',
  error: '<circle cx="12" cy="12" r="9"/><path d="M9 9l6 6M15 9l-6 6"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
  "link-off": '<path d="M15.7 14 18.7 11a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M8.3 10l-3 3a4 4 0 0 0 5.7 5.7l1-1"/><path d="M4 4l16 16"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m10.9 12.1 8.6-8.6M16.5 6.5l3 3M14 9l2 2"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.6 2.2c-.7.4-1.1 1-1.1 1.8"/><path d="M12 17h.01"/>',
  external: '<path d="M14 4h6v6"/><path d="M20 4 11 13"/><path d="M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4"/>',
  lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
};

// icon returns an <svg> element for a name from ICONS. Only the fixed markup
// above is set with innerHTML; names from the registry are just lookup keys.
function icon(name, size = 18) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  for (const [k, v] of Object.entries({
    width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor",
    "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true",
  })) svg.setAttribute(k, v);
  svg.innerHTML = Object.hasOwn(ICONS, name) ? ICONS[name] : ICONS.tool;
  return svg;
}
