const $ = (selector) => document.querySelector(selector);
const providers = [
  "AWS",
  "GCP",
  "AWS GovCloud",
  "OCI",
  "Tencent",
  "Alibaba Cloud",
  "GitHub",
  "Azure",
];
const colors = [
  "#41cde9",
  "#9e87ff",
  "#ffb663",
  "#42d4a6",
  "#669aff",
  "#f38098",
  "#b4c3dc",
  "#4285ff",
];
const roles = [
  "Incident reader",
  "Log viewer",
  "Audit reader",
  "DB operator",
  "Storage reader",
  "Cluster viewer",
  "read",
  "Reader",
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
  "Explore temporary access to cloud accounts, Azure subscriptions and GitHub repositories or teams.",
  "Select a request to review its justification and history.",
  "Review confirmed grants, simulate expiry or revoke access early.",
  "Select an event to inspect its redacted SIEM preview.",
];
const tones = {
  Active: "green",
  Pending: "amber",
  Denied: "red",
  Expired: "muted",
  Revoked: "purple",
};
const durations = [30, 60, 120, 240];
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
// Advance a synthetic clock per request. Approvals follow creation by 90 s
// for new requests, with varied delays in the historical sample.
function transition(r, status, actor, delay = 90) {
  const time = r.events.length
    ? r.events[0].time + (status === "Expired" ? r.duration * 60 : delay) * 1000
    : now.getTime() - r.age * 86400000;
  r.status = status;
  r.events.unshift({
    status,
    actor,
    time,
    id: crypto.randomUUID(),
    order: ++eventNumber,
  });
}
let eventNumber = 0;
function request(person, cloud, duration, reason, age = 0) {
  const r = {
    id: records.length + 1,
    person,
    cloud,
    scope: providers[cloud] === "Azure"
      ? { Tenant: "azure-primary", Subscription: "Platform" }
      : providers[cloud] === "GitHub"
        ? { Organization: "sample-platform", Repository: "gateway" }
        : {},
    role: roles[cloud],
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
      const cloud = [33, 55, 69, 81, 89, 93, 97, 100].findIndex(
        (end) => hash < end,
      );
      const r = request(
        people[(day + j) % people.length],
        cloud,
        ["GitHub", "Azure"].includes(providers[cloud]) ? 60 : durations[j % durations.length],
        reasons[j % 3],
        29 - day,
      );
      if (!r.age && j % 7 === 5) continue;
      if ((j + day) % 9 === 0) {
        transition(r, "Denied", "Jordan Lee");
        continue;
      }
      transition(r, "Active", "Jordan Lee", 30 + hash * 2);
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
function metrics(rows) {
  const grants = rows.filter(granted);
  const hours = grants.reduce((sum, r) => sum + r.duration, 0) / 60;
  const seconds = grants
    .map(
      (r) =>
        (r.events.find((e) => e.status === "Active")?.time -
          r.events.find((e) => e.status === "Pending")?.time) /
        1000,
    )
    .filter((n) => Number.isFinite(n) && n >= 0)
    .sort((a, b) => a - b);
  const n = seconds.length;
  const median = n
    ? (seconds[Math.floor((n - 1) / 2)] + seconds[Math.floor(n / 2)]) / 2
    : null;
  $("#metrics div").replaceChildren(
    element("b", rows.length + (rows.length === 1 ? " request" : " requests")),
    element("span", hours + " granted hours"),
    element(
      "span",
      n
        ? median + " s median approval · " + n + (n === 1 ? " pair" : " pairs")
        : "No approval pairs",
    ),
  );
  $("#csv").onclick = () => {
    // Fixed keys and numeric aggregates only, even for arbitrary search text.
    const csv =
      [
        "metric,value",
        "coverage,filtered",
        "unique_requests," + rows.length,
        "granted_hours," + hours,
        "median_seconds," + (median ?? ""),
        "valid_pairs," + n,
      ].join("\r\n") + "\r\n";
    const link = element("a");
    link.download = "demo-metrics.csv";
    link.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
}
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
      r.role,
      ...Object.values(r.scope),
      event.status,
      event.actor,
      action[event.status],
      r.id,
    ]
      .join(" ")
      .toLowerCase()
      .includes(match),
  );
  $("#metrics").hidden = tab !== 1;
  if (tab === 1) metrics(rows.map(({ r }) => r));
  const size = tab ? 10 : 5;
  $("#records").innerHTML =
    `<div class="row head"><span>${audit ? "Actor" : "Requester"}</span><span>Provider</span><span>${audit ? "Request" : "Role"}</span><span>Duration</span><span>${audit ? "Event" : "Status"}</span><span>Date</span></div>` +
    rows
      .slice(page * size, (page + 1) * size)
      .map(({ r, event }) => {
        const name = audit ? event.actor : r.person;
        return `<button class="row" data-id="${r.id}" data-order="${event.order}">
      <span class="person"><span class="avatar" style="--tone:${colors[r.id % colors.length]}">${name
        .split(" ")
        .map((s) => s[0])
        .join("")}</span><b>${name}</b></span>
      <span>${dot(r.cloud)}</span><span>${audit ? "#" + r.id + " · " + r.person : r.role}</span>
      <span>${r.duration} min</span><span class="status" style="--tone:var(--${tones[event.status]})"><i></i>${audit ? action[event.status] : event.status}</span>
      <span>${date(r.age)}</span><span>›</span></button>`;
      })
      .join("") +
    (rows.length ? "" : '<p class="top">No records match these filters.</p>');
  document.querySelectorAll("[data-id]").forEach(
    (b) =>
      (b.onclick = () => {
        const r = records.find((r) => r.id === Number(b.dataset.id));
        details(
          r,
          false,
          audit && r.events.find((e) => e.order === Number(b.dataset.order)),
        );
      }),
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
  const select = element(
    "select",
    ...values.map((value) => element("option", value)),
  );
  select.id = id;
  select.setAttribute("aria-label", label);
  return element("label", label, select);
}
function tools(...buttons) {
  const box = element("div", ...buttons);
  box.className = "tools";
  buttons.at(-1).className = "primary";
  return box;
}
function risk(duration) {
  return duration > 120
    ? "Human approval required · Sensitive requests over two hours bypass automatic approval."
    : "Try 240 min to trigger the sensitive request policy.";
}
const tenants = {
  "azure-primary": { Platform: ["Reader"], Operations: ["Reader"] },
  "azure-dev": { Sandbox: ["Reader"], Integration: ["Reader", "Contributor"] },
  "azure-research": { Experiments: ["Reader"] },
};
const organizations = {
  "sample-platform": {
    repositories: ["gateway", "build-tools"],
    teams: [
      { name: "incident-response", repository: "gateway" },
      { name: "build-support", repository: "build-tools" },
    ],
  },
  "sample-labs": { repositories: ["models", "notebooks"], teams: [] },
};

// Rebuild dependent pickers on scope changes. Only the synthetic catalog
// supplies values for a grant, including the role rendered in the table.
function configureTarget(container, cloud, setDuration) {
  container.replaceChildren();
  const pick = (label, id, choices, update) => {
    const wrapper = field(label, id, choices);
    const select = wrapper.lastChild;
    container.append(wrapper);
    select.onchange = () => {
      while (wrapper.nextSibling) wrapper.nextSibling.remove();
      update(choices[select.selectedIndex]);
    };
    select.onchange();
  };
  if (providers[cloud] === "Azure") {
    pick("Tenant", "tenant", Object.keys(tenants), (Tenant) => {
      const subscriptions = tenants[Tenant];
      pick("Subscription", "subscription", Object.keys(subscriptions), (Subscription) => {
        pick("Azure role", "role", subscriptions[Subscription], (role) => {
          setDuration({ Tenant, Subscription }, role, role === "Reader" ? [60, 120] : [60]);
        });
      });
    });
  } else if (providers[cloud] === "GitHub") {
    pick("Organization", "organization", Object.keys(organizations), (Organization) => {
      const { repositories, teams } = organizations[Organization];
      const types = teams.length ? ["Repository", "Team"] : ["Repository"];
      pick("Access type", "kind", types, (kind) => {
        if (kind === "Team") {
          pick("Eligible team", "team", teams.map(t => t.name), (Team) => {
            const { repository } = teams.find(t => t.name === Team);
            container.append(element("p", "Membership grants access to " + repository + "."));
            setDuration({ Organization, Team, Repository: repository }, "member", [60]);
          });
        } else {
          pick("Repository", "repository", repositories, (Repository) => {
            pick("Permission", "permission", ["read", "triage", "write"], (role) => {
              setDuration({ Organization, Repository }, role, [60, 120]);
            });
          });
        }
      });
    });
  } else setDuration({}, roles[cloud], durations);
}
function policy(scope, minutes) {
  if (scope.Tenant)
    return "Human approval required · Durations follow the selected Azure role limit.";
  if (scope.Organization)
    return "Human approval required · Only eligible targets are shown.";
  return risk(minutes);
}
function create(tour) {
  const notice = element("p");
  notice.className = "notice";
  notice.setAttribute("role", "status");
  const submit = element("button", "Submit request →");
  submit.id = "submit";
  const scopeFields = element("div");
  const durationField = element("div");
  const target = field(
    "Provider and role",
    "target",
    providers.map((name, i) =>
      name === "Azure" ? name : name === "GitHub" ? "GitHub · Repository or team" : name + " · " + roles[i],
    ),
  );
  target.lastChild.onchange = () => {
    const cloud = target.lastChild.selectedIndex;
    configureTarget(scopeFields, cloud, (scope, role, limits) => {
      const duration = field("Duration", "duration", limits.map(n => n + " min"));
      durationField.replaceChildren(duration);
      const minutes = () => limits[duration.lastChild.selectedIndex];
      duration.lastChild.onchange = () => {
        notice.textContent = policy(scope, minutes());
      };
      duration.lastChild.onchange();
      submit.onclick = () => {
        const r = request("Alex Morgan", cloud, minutes(), reasons[$("#reason").selectedIndex]);
        r.scope = scope;
        r.role = role;
        navigate(1);
        details(r, tour);
      };
    });
  };
  target.lastChild.onchange();
  show(
    tour ? "Walkthrough · 1 of 4" : "Simulated request",
    "Request access",
    element("p", "As Alex Morgan, choose a cloud role, Azure subscription or GitHub repository or team."),
    target,
    scopeFields,
    durationField,
    field("Justification", "reason", reasons),
    notice,
    tools(submit),
  );
}
function review(r, tour) {
  // This dataset models confirmed human grants only. GitHub is out of scope.
  if (r.review && r.status !== "Active")
    return element("p", r.review + " · Casey Kim");
  if (r.review) {
    return element(
      "p",
      r.review +
        " · Casey Kim. " +
        (r.review === "Certified"
          ? "Original expiry unchanged."
          : "Administrator follow-up required. A flag alone does not revoke access."),
    );
  }
  if (r.status !== "Active" || providers[r.cloud] === "GitHub") return "";
  const certify = element("button", "Certify");
  const flag = element("button", "Flag for revocation");
  function record(decision) {
    r.review = decision;
    details(r, tour);
  }
  certify.onclick = () => record("Certified");
  flag.onclick = () => record("Flagged");
  const box = element(
    "div",
    element("b", "Independent review · Casey Kim"),
    element("p", "Neither decision changes access or expiry."),
    certify,
    flag,
  );
  box.className = "notice";
  return box;
}
function siemTime(time) {
  // Match Python datetime.isoformat() for UTC, including optional microseconds.
  const iso = new Date(time).toISOString();
  return iso.endsWith(".000Z")
    ? iso.slice(0, -5) + "+00:00"
    : iso.slice(0, -1) + "000+00:00";
}
function preview(r, event) {
  const actions = {
    Pending: "request.created",
    Active: "request.approved",
    Denied: "request.denied",
    Expired: "grant.expired",
    Revoked: "grant.revoked",
  };
  const payload = {
    event_id: event.id,
    event_time: siemTime(event.time),
    action: actions[event.status],
    provider: r.scope.Tenant ?? ["aws", "gcp", "aws-gov", "oci", "tencent", "alicloud", "github"][
      r.cloud
    ],
  };
  return element(
    "details",
    element("summary", "SIEM preview"),
    element("p", "Redacted sample · No data sent."),
    element("pre", JSON.stringify(payload, null, 2)),
  );
}
function details(r, tour = false, event = null) {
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
    pending && (r.duration > 120 || r.scope.Tenant || r.scope.Organization)
      ? element("b", policy(r.scope, r.duration)) : "",
    event ? preview(r, event) : "",
    line("Requester", r.person),
    line(
      "Provider",
      providers[r.cloud] + (providers[r.cloud] === "GitHub" ? " (experimental)" : ""),
    ),
    ...Object.entries(r.scope).map(([key, value]) => line(key, value)),
    line("Role", r.role),
    line("Duration", r.duration + " min"),
    element("p", r.reason),
    element("b", "History · #" + r.id),
    element(
      "ol",
      ...r.events
        .slice()
        .reverse()
        .map((e) =>
          element(
            "li",
            element("time", date(r.age)),
            action[e.status] + " · " + e.actor,
          ),
        ),
    ),
    review(r, tour),
    pending
      ? tools(decision("Deny", "Denied"), decision("Approve", "Active"))
      : active
        ? tools(
            decision("Revoke", "Revoked"),
            decision("Simulate expiry", "Expired"),
          )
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
function check(label) {
  const input = element("input");
  input.type = "checkbox";
  return element("label", input, label);
}
function install() {
  const admin = check("Add sample administrator");
  const doctor = element("button", "Run demo doctor");
  const evidence = element("button", "Release evidence");
  const report = element("p", "Run the offline checks on this sample draft.");
  report.setAttribute("role", "status");
  admin.onchange = () =>
    (report.textContent = "Draft changed. Run the checks again.");
  doctor.onclick = () => {
    report.textContent = admin.firstChild.checked
      ? "Offline checks passed · Verify live sign-in and provider removal in a pilot."
      : "Missing administrator · Add the sample administrator and retry.";
  };
  evidence.onclick = release;
  show(
    "Setup · Simulation only",
    "First install",
    element(
      "ol",
      element(
        "li",
        "Prepare a pilot account, private state and DNS. Keep intake closed.",
      ),
      element("li", "Connect Slack and OIDC. Assign a first administrator."),
      element(
        "li",
        "Review the AWS provider draft and run make doctor before deployment.",
      ),
    ),
    admin,
    report,
    tools(evidence, doctor),
  );
}
function release() {
  const checks = [
    "Protect main and verify offline checks and security review for the exact commit.",
    "Test fresh install, OIDC, SCIM and Slack decisions in isolation.",
    "Verify expiry and early revocation directly for every provider, including Azure tenants, GitHub repositories and teams.",
    "Rehearse recovery, rollback and teardown. Obtain independent review of the private report.",
  ].map(check);
  const status = element("p");
  status.setAttribute("role", "status");
  function update() {
    status.textContent =
      checks.filter((c) => c.firstChild.checked).length + " of " + checks.length + " rehearsed";
  }
  checks.forEach((c) => (c.onchange = update));
  update();
  const back = element("button", "Back to install");
  back.onclick = install;
  show(
    "Rehearsal only",
    "Release evidence",
    element("b", "Stable publication blocked"),
    element(
      "p",
      "A real pilot and reviewed private attestation are required. This checklist is synthetic.",
    ),
    ...checks,
    status,
    tools(back),
  );
}
function consolePermissions() {
  const permissions = {
    Audit: "read",
    "API keys": "none",
    Rules: "none",
    "SCIM tokens": "none",
    "Account sync": "none",
    Workflows: "none",
    Requests: "none",
    Sandboxes: "none",
  };
  const area = field("Console area", "area", Object.keys(permissions));
  const level = field("Permission", "level", ["none", "read", "edit"]);
  const result = element("p");
  result.setAttribute("role", "status");
  const key = element("p");
  key.className = "notice";
  key.setAttribute("role", "status");
  const issue = element("button", "Issue sample key");
  const advance = element("button", "Advance 90 days");
  let issued = false;
  let expired = false;
  function render() {
    const name = area.lastChild.value;
    const permission = permissions[name];
    level.lastChild.value = permission;
    result.textContent = name + " · " + {
      none: "Access denied",
      read: "View only",
      edit: "View and edit",
    }[permission];
    const keys = permissions["API keys"];
    issue.disabled = keys !== "edit" || issued;
    advance.disabled = !issued;
    key.textContent = keys === "none"
      ? "API keys hidden · Select API keys and grant edit to issue a sample key."
      : issued
        ? "Active · requests:read · Expires in 90 days"
        : expired
          ? "Expired · Access denied"
          : "No keys issued · Edit permission required to issue keys.";
  }
  area.lastChild.onchange = render;
  level.lastChild.onchange = () => {
    permissions[area.lastChild.value] = level.lastChild.value;
    render();
  };
  issue.onclick = () => {
    issued = true;
    expired = false;
    render();
  };
  advance.onclick = () => {
    issued = false;
    expired = true;
    render();
  };
  render();
  show(
    "Delegation · Simulation only",
    "Console permissions",
    element("p", "Start with an auditor. Change one area at a time and test a sample key with the maximum 90-day lifetime. Closing resets this exercise."),
    area,
    level,
    result,
    key,
    tools(advance, issue),
  );
}
$("#permissions").onclick = consolePermissions;
$("#guide").onclick = install;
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
