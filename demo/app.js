const $ = (selector) => document.querySelector(selector);
const providers = [
  "AWS",
  "GCP",
  "AWS GovCloud",
  "OCI",
  "Tencent",
  "Alibaba Cloud",
  "GitHub",
];
const colors = [
  "#41cde9",
  "#9e87ff",
  "#ffb663",
  "#42d4a6",
  "#669aff",
  "#f38098",
  "#b4c3dc",
];
const roles = [
  "Incident reader",
  "Log viewer",
  "Audit reader",
  "DB operator",
  "Storage reader",
  "Cluster viewer",
  "Repo maintainer",
];
const people = [
  "Maya Chen",
  "Noah Brooks",
  "Aria Singh",
  "Leo Reyes",
  "Sam Taylor",
  "Zoe Blake",
  "Alex Morgan",
];
const tabs = ["Overview", "Requests", "Active grants", "Audit log"];
const descriptions = [
  "Track temporary access across your cloud accounts and repositories.",
  "Select a request to review its justification and history.",
  "Select a grant to simulate expiry or revoke access early.",
  "Inspect each decision and access change in this session.",
];
const tones = {
  Active: "green",
  Pending: "amber",
  Denied: "red",
  Expired: "muted",
  Revoked: "purple",
};
const reasons = [
  "Investigate a service incident",
  "Verify a deployment",
  "Review audit findings",
];
const now = new Date();
const records = [];
let tab = 0,
  days = 30,
  page = 0;
const modal = $("dialog");
const provider = $("#filters select");
const search = $("input");
const count = (rows, status) => rows.filter((r) => r.status === status).length;
const granted = (r) => ["Active", "Expired", "Revoked"].includes(r.status);
const dot = (i) => `<i style="--tone:${colors[i]}"></i>${providers[i]}`;
const date = (age) => {
  const d = new Date(now);
  d.setDate(d.getDate() - age);
  return age
    ? d.toLocaleDateString("en-US", { month: "short", day: "numeric" })
    : "Today";
};
function transition(r, status, actor) {
  r.status = status;
  r.events.unshift({ status, actor, order: ++eventNumber });
}
let eventNumber = 0;
function request(person, cloud, duration, reason, age = 0) {
  const r = {
    id: records.length + 1,
    person,
    cloud,
    duration,
    reason,
    age,
    events: [],
  };
  records.unshift(r);
  transition(r, "Pending", person);
  return r;
}
function seed() {
  const volume = [
    18, 22, 16, 25, 29, 21, 13, 18, 24, 21, 32, 28, 17, 15, 22, 26, 20, 24, 36,
    31, 22, 17, 20, 29, 23, 30, 34, 25, 21, 28,
  ];
  volume.forEach((n, day) => {
    for (let j = 0; j < n; j++) {
      const hash = (day * 37 + j * 13) % 100;
      const cloud = [33, 55, 69, 81, 89, 95, 100].findIndex(
        (end) => hash < end,
      );
      const r = request(
        people[(day + j) % 7],
        cloud,
        [30, 60, 120, 240][j % 4],
        reasons[j % 3],
        29 - day,
      );
      if (!r.age && j % 7 === 5) continue;
      if ((j + day) % 9 === 0) {
        transition(r, "Denied", "Jordan Lee");
        continue;
      }
      transition(r, "Active", "Jordan Lee");
      if (r.age || j % 4 === 0) transition(r, "Expired", "Timer");
    }
  });
}
function path(values, max) {
  const y = (v) => 100 - (v * 100) / max;
  const step = 600 / (values.length - 1);
  return values
    .map((v, i) =>
      i
        ? `C${(i - 0.5) * step} ${y(values[i - 1])} ${(i - 0.5) * step} ${y(v)} ${i * step} ${y(v)}`
        : `M0 ${y(v)}`,
    )
    .join(" ");
}
function stroke(values, max, tone, id) {
  const d = path(values, max);
  return `<defs><linearGradient id="${id}" x2="0" y2="1"><stop stop-color="var(--${tone})" stop-opacity=".22"/><stop offset="1" stop-color="var(--${tone})" stop-opacity="0"/></linearGradient></defs>
    <path d="${d} L600 100 H0Z" fill="url(#${id})"/>
    <path d="${d}" fill="none" stroke="var(--${tone})" stroke-width="2" vector-effect="non-scaling-stroke"/>`;
}
function overview() {
  const rows = records.filter((r) => r.age < days);
  const daily = Array.from({ length: days }, (_, i) =>
    rows.filter((r) => r.age === days - i - 1),
  );
  const totals = daily.map((a) => a.length);
  const accepted = daily.map((a) => a.filter(granted).length);
  const max = Math.ceil(Math.max(...totals) / 8) * 8;
  const cards = [
    ["Total requests", rows.length, `Last ${days} days`, "cyan", totals],
    [
      "Active grants",
      count(rows, "Active"),
      "Currently granted",
      "green",
      rows.slice(0, 15).map((_, i) => count(rows.slice(14 - i), "Active")),
    ],
    [
      "Pending review",
      count(rows, "Pending"),
      "Awaiting a decision",
      "amber",
      rows.slice(0, 15).map((_, i) => count(rows.slice(14 - i), "Pending")),
    ],
    [
      "Approval rate",
      Math.round(
        (rows.filter(granted).length * 100) /
          (rows.length - count(rows, "Pending")),
      ) + "%",
      "Decided requests",
      "purple",
      accepted.map((v, i) => v / totals[i]),
    ],
  ];
  let angle = 0;
  const counts = providers.map(
    (_, i) => rows.filter((r) => r.cloud === i).length,
  );
  const segments = counts.map((n, i) => {
    const start = angle;
    angle += (360 * n) / rows.length;
    return `${colors[i]} ${start}deg ${angle - 0.95}deg,var(--panel) ${angle - 0.95}deg ${angle}deg`;
  });
  $("#overview").innerHTML = `<div class="cards">${cards
    .map(
      ([label, value, note, tone, trend], i) => `
    <div class="panel"><i style="--tone:var(--${tone})"></i>${label}<b>${value}</b><span>${note}</span>
    <svg aria-hidden="true" viewBox="0 -5 600 110" preserveAspectRatio="none">${stroke(trend, Math.max(...trend, 1), tone, "card" + i)}</svg></div>`,
    )
    .join("")}</div>
    <div class="charts"><div class="panel">
    <div class="line"><h2>Access activity</h2><div class="key"><span><i></i>Requests</span><span><i style="--tone:var(--purple)"></i>Approved</span></div></div>
    <div class="plot" role="img" aria-label="Daily request and approval volumes">
    ${[0, 1, 2, 3, 4].map((n) => `<span class="tick" style="bottom:${n * 25}%">${(max * n) / 4}</span>`).join("")}
    <svg viewBox="0 0 600 100" preserveAspectRatio="none">
    <path d="M0 0H600 M0 25H600 M0 50H600 M0 75H600 M0 100H600" stroke="var(--edge)" vector-effect="non-scaling-stroke"/>
    ${stroke(accepted, max, "purple", "accepted") + stroke(totals, max, "cyan", "requests")}</svg>
    ${[0, 1, 2, 3, 4].map((i) => `<span class="date" style="left:${i * 25}%">${date(Math.round(((days - 1) * (4 - i)) / 4))}</span>`).join("")}
    <output hidden></output></div></div>
    <div class="panel"><h2>Requests by provider</h2><div class="breakdown">
    <div class="ring" style="background:conic-gradient(${segments.join(",")})"><div><b>${rows.length}</b>Requests</div></div>
    <div class="legend">${counts.map((n, i) => `<button class="line" data-provider="${i}"><span>${dot(i)}</span><b>${n}</b></button>`).join("")}</div></div></div></div>`;
  const plot = $(".plot"),
    tip = $("output");
  plot.onpointermove = (e) => {
    const x =
      (e.clientX - plot.getBoundingClientRect().left) / plot.clientWidth;
    const i = Math.max(0, Math.min(days - 1, Math.round(x * (days - 1))));
    tip.hidden = false;
    tip.style.left =
      Math.max(0, Math.min(plot.clientWidth - 140, x * plot.clientWidth)) +
      "px";
    tip.textContent = `${date(days - i - 1)} · ${totals[i]} requests · ${accepted[i]} approved`;
  };
  plot.onpointerleave = () => (tip.hidden = true);
  document
    .querySelectorAll("[data-provider]")
    .forEach((b) => (b.onclick = () => navigate(1, b.dataset.provider)));
}
const action = {
  Pending: "Requested",
  Active: "Approved",
  Denied: "Denied",
  Revoked: "Revoked",
  Expired: "Expired",
};
function list() {
  const audit = tab === 3;
  const match = search.value.trim().toLowerCase();
  let rows = records.filter(
    (r) =>
      (tab !== 2 || r.status === "Active") &&
      (!provider.value || r.cloud === Number(provider.value)) &&
      (tab !== 0 || r.age < days),
  );
  rows = rows.flatMap((r) =>
    (audit ? r.events : r.events.slice(0, 1)).map((event) => ({ r, event })),
  );
  if (audit) rows.sort((a, b) => b.event.order - a.event.order);
  rows = rows.filter(({ r, event }) =>
    [
      r.person,
      providers[r.cloud],
      roles[r.cloud],
      event.status,
      event.actor,
      action[event.status],
      r.id,
    ]
      .join(" ")
      .toLowerCase()
      .includes(match),
  );
  const size = tab ? 10 : 5;
  $("#records").innerHTML =
    `<div class="row head"><span>${audit ? "Actor" : "Requester"}</span><span>Provider</span><span>${audit ? "Request" : "Role"}</span><span>Duration</span><span>${audit ? "Event" : "Status"}</span><span>Date</span></div>` +
    rows
      .slice(page * size, (page + 1) * size)
      .map(({ r, event }) => {
        const name = audit ? event.actor : r.person;
        return `<button class="row" data-id="${r.id}">
      <span class="person"><span class="avatar" style="--tone:${colors[r.id % 7]}">${name
        .split(" ")
        .map((s) => s[0])
        .join("")}</span><b>${name}</b></span>
      <span>${dot(r.cloud)}</span><span>${audit ? "#" + r.id + " · " + r.person : roles[r.cloud]}</span>
      <span>${r.duration} min</span><span class="status" style="--tone:var(--${tones[event.status]})"><i></i>${audit ? action[event.status] : event.status}</span>
      <span>${date(r.age)}</span><span>›</span></button>`;
      })
      .join("") +
    (rows.length ? "" : '<p class="top">No records match these filters.</p>');
  document
    .querySelectorAll("[data-id]")
    .forEach(
      (b) =>
        (b.onclick = () =>
          details(records.find((r) => r.id === Number(b.dataset.id)))),
    );
  $("#pagination").innerHTML =
    `${rows.length} records · Page ${page + 1} of ${Math.max(1, Math.ceil(rows.length / size))}<div><button id="prev" ${page ? "" : "disabled"}>← Previous</button><button id="next" ${(page + 1) * size >= rows.length ? "disabled" : ""}>Next →</button></div>`;
  $("#prev").onclick = () => {
    page--;
    list();
  };
  $("#next").onclick = () => {
    page++;
    list();
  };
}
function navigate(index, filter = "") {
  tab = index;
  page = 0;
  provider.value = filter;
  search.value = "";
  document
    .querySelectorAll("nav button")
    .forEach((b, i) =>
      i === tab
        ? b.setAttribute("aria-current", "page")
        : b.removeAttribute("aria-current"),
    );
  $("h1").textContent = tab ? tabs[tab] : "Access overview";
  $("#subtitle").textContent = descriptions[tab];
  $("#listTitle").textContent = [
    "Recent requests",
    "All requests",
    "Current access",
    "Activity history",
  ][tab];
  $("#overview").hidden = $("#all").hidden = !!tab;
  $("#filters").hidden = $("#pagination").hidden = !tab;
  $("#range").hidden = !!tab;
  if (!tab) overview();
  list();
}
function element(tag, ...children) {
  const node = document.createElement(tag);
  node.append(...children);
  return node;
}
function show(label, title, ...body) {
  const heading = element("h2", title);
  heading.id = "title";
  $("#content").replaceChildren(element("small", label), heading, ...body);
  if (!modal.open) modal.showModal();
  $("#content select, #content button.primary")?.focus();
}
function field(label, id, values) {
  const select = element("select", ...values.map((value) => element("option", value)));
  select.id = id;
  return element("label", label, select);
}
function tools(...buttons) {
  const box = element("div", ...buttons);
  box.className = "tools";
  buttons.at(-1).className = "primary";
  return box;
}
function create(tour) {
  const submit = element("button", "Submit request →");
  submit.id = "submit";
  show(
    tour ? "Walkthrough · 1 of 4" : "Simulated request",
    "Request access",
    element("p", "As Alex Morgan, choose a temporary role. No account or credentials are needed."),
    field(
      "Provider and role",
      "target",
      providers.map(
        (v, i) => v + " · " + roles[i] + (i === 6 ? " (experimental)" : ""),
      ),
    ),
    field("Duration", "duration", ["30 min", "60 min", "120 min", "240 min"]),
    field("Justification", "reason", reasons),
    tools(submit),
  );
  $("#submit").onclick = () => {
    const r = request(
      "Alex Morgan",
      $("#target").selectedIndex,
      parseInt($("#duration").value, 10),
      $("#reason").value,
    );
    navigate(1);
    details(r, tour);
  };
}
function details(r, tour = false) {
  const pending = r.status === "Pending",
    active = r.status === "Active";
  const step = pending ? 2 : active ? 3 : 4;
  const hint = pending
    ? "As Jordan Lee, review the request before giving access."
    : active
      ? "Access is active. Fast-forward the timer to see automatic removal."
      : "The audit log preserves the request and each decision.";
  function line(label, value) {
    const row = element("div", element("span", label), value);
    row.className = "line";
    return row;
  }
  function decision(label, state) {
    const button = element("button", label);
    button.dataset.state = state;
    return button;
  }
  const audit = element("button", "View audit log →");
  audit.id = "audit";
  show(
    tour ? "Walkthrough · " + step + " of 4" : "Request #" + r.id,
    r.status === "Active" ? "Active grant" : r.status,
    element("p", hint),
    line("Requester", r.person),
    line("Provider", providers[r.cloud] + (r.cloud === 6 ? " (experimental)" : "")),
    line("Role", roles[r.cloud]),
    line("Duration", r.duration + " min"),
    element("p", r.reason),
    element("b", "History · #" + r.id),
    element("ol", ...r.events.slice().reverse().map((e) =>
      element("li", element("time", date(r.age)), action[e.status] + " · " + e.actor),
    )),
    pending
      ? tools(decision("Deny", "Denied"), decision("Approve", "Active"))
      : active
        ? tools(decision("Revoke", "Revoked"), decision("Simulate expiry", "Expired"))
        : tools(audit),
  );
  document.querySelectorAll("[data-state]").forEach(
    (b) =>
      (b.onclick = () => {
        const status = b.dataset.state;
        transition(r, status, status === "Expired" ? "Timer" : "Jordan Lee");
        navigate(status === "Active" ? 2 : 3);
        details(r, tour);
      }),
  );
  if ($("#audit"))
    $("#audit").onclick = () => {
      modal.close();
      navigate(3);
    };
}
$("nav").innerHTML = tabs.map((t) => `<button>${t}</button>`).join("");
document
  .querySelectorAll("nav button")
  .forEach((b, i) => (b.onclick = () => navigate(i)));
provider.innerHTML =
  '<option value="">All providers</option>' +
  providers.map((v, i) => `<option value="${i}">${v}</option>`).join("");
provider.onchange = search.oninput = () => {
  page = 0;
  list();
};
$("#range").innerHTML = [7, 14, 30]
  .map((d) => `<button aria-pressed="${d === days}">${d} days</button>`)
  .join("");
document.querySelectorAll("#range button").forEach(
  (b) =>
    (b.onclick = () => {
      $("#range [aria-pressed=true]").setAttribute("aria-pressed", "false");
      b.setAttribute("aria-pressed", "true");
      days = parseInt(b.textContent, 10);
      navigate(0);
    }),
);
$("#theme").onclick = () => {
  $("#theme").textContent = document.body.classList.toggle("light") ? "☾" : "☼";
};
$("#all").onclick = () => navigate(1);
$("#tour").onclick = () => create(true);
$("#create").onclick = () => create(false);
$("#close").onclick = () => modal.close();
$("#reset").onclick = () => location.reload();
seed();
navigate(0);
