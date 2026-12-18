"use strict";

// Police MDT. Shows what the server sends; every lookup and change goes back to the server.
(function () {
  const ORIGIN = "https://americasm-nui.local";
  const TITLES = { people: "People", person: "Person", plates: "Plates", reports: "Reports", report: "Report", write: "New report" };
  let reqId = 1;
  let tag = 0;
  let toastTimer = 0;
  let current = null; // citizen id of the open person file
  const waiting = {};
  const $ = (id) => document.getElementById(id);

  function asList(value) {
    if (Array.isArray(value)) return value;
    if (value && typeof value === "object") return Object.values(value);
    return [];
  }

  function post(callback, payload) {
    const envelope = { callback: callback, reqId: reqId++, payload: payload || {} };
    if (window.parent && window.parent !== window) {
      window.parent.postMessage(envelope, ORIGIN);
    } else if (window.chrome && window.chrome.webview) {
      window.chrome.webview.postMessage(JSON.stringify(envelope));
    }
  }

  function ask(what, args, done) {
    tag += 1;
    waiting[tag] = done;
    post("mdt", { what: what, tag: tag, args: args || [] });
  }

  function el(tag_, cls, text) {
    const node = document.createElement(tag_);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function toast(text, good) {
    const node = $("toast");
    node.textContent = String(text).charAt(0).toUpperCase() + String(text).slice(1);
    node.className = "toast " + (good ? "good" : "bad");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.add("hidden"), 2800);
  }

  function day(unix) {
    return new Date((Number(unix) || 0) * 1000).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
  }

  function pill(text, cls) {
    return el("span", "pill " + (cls || ""), text);
  }

  function button(text, cls, onClick) {
    const b = el("button", "btn " + cls, text);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  function row(title, sub, right, onClick) {
    const r = el("article", "row" + (onClick ? "" : " static"));
    const left = el("div");
    const t = el("div", "row-title", title);
    left.appendChild(t);
    if (sub) left.appendChild(el("div", "row-sub", sub));
    r.appendChild(left);
    if (right) r.appendChild(right);
    if (onClick) r.addEventListener("click", onClick);
    return r;
  }

  function empty(list, text) {
    list.replaceChildren(el("div", "empty", text));
  }

  function show(view) {
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("hidden", v.id !== "view-" + view));
    const tabView = view === "person" ? "people" : view === "report" ? "reports" : view;
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.view === tabView));
    $("view-title").textContent = TITLES[view];
    if (view === "reports") loadReports();
  }

  function warrantsPill(n) {
    return n > 0 ? pill(n === 1 ? "1 warrant" : n + " warrants", "red") : pill("Clear", "green");
  }

  function openPerson(citizenid) {
    current = citizenid;
    ask("person", [citizenid], (res) => {
      if (!res.ok) return toast(res.error, false);
      renderPerson(res);
      show("person");
    });
  }

  function renderPerson(res) {
    const p = res.person;
    const warrants = asList(res.warrants);
    const vehicles = asList(res.vehicles);
    const reports = asList(res.reports);
    const view = $("view-person");
    const head = el("div", "inline");
    const name = el("div");
    name.appendChild(el("div", "person-name", p.name));
    name.appendChild(el("div", "row-sub", p.citizenid + " · born " + p.dob));
    head.appendChild(name);
    head.appendChild(warrantsPill(warrants.length));
    const facts = el("div", "facts");
    [["Job", p.job], ["Height", p.height + " cm"], ["Phone", p.phone || "None"]].forEach(([k, v]) => {
      const f = el("div", "fact");
      f.appendChild(el("span", "label", k));
      f.appendChild(el("div", "value", v));
      facts.appendChild(f);
    });
    const parts = [head, facts];
    if (p.jailedUntil > 0) {
      const j = row("In jail", "Until " + new Date(p.jailedUntil * 1000).toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit" }),
        button("Release", "ghost-btn", () => ask("unjail", [p.citizenid], (r) => { toast(r.ok ? "Released" : r.error, r.ok); if (r.ok) openPerson(p.citizenid); })));
      parts.push(j);
    }

    parts.push(el("h2", "section-title", "Warrants"));
    if (warrants.length === 0) parts.push(el("div", "empty", "No active warrants."));
    warrants.forEach((w) => parts.push(row(w.reason, "Issued " + day(w.created_at),
      button("Clear", "ghost-btn", () => ask("clear", [w.id], (r) => { toast(r.ok ? "Warrant cleared" : r.error, r.ok); if (r.ok) openPerson(p.citizenid); })))));
    const add = el("div", "inline");
    const field = el("label", "field");
    field.appendChild(el("span", "label", "New warrant"));
    const reason = el("input", "input");
    reason.maxLength = 160;
    reason.placeholder = "Reason";
    field.appendChild(reason);
    add.appendChild(field);
    add.appendChild(button("Issue", "", () => {
      if (reason.value.trim().length < 2) return toast("Add a reason", false);
      ask("warrant", [p.citizenid, reason.value.trim()], (r) => { toast(r.ok ? "Warrant issued" : r.error, r.ok); if (r.ok) openPerson(p.citizenid); });
    }));
    parts.push(add);

    parts.push(el("h2", "section-title", "Vehicles"));
    if (vehicles.length === 0) parts.push(el("div", "empty", "No registered vehicles."));
    vehicles.forEach((v) => parts.push(row(v.plate, v.model, pill(v.state))));

    parts.push(el("h2", "section-title", "Reports"));
    if (reports.length === 0) parts.push(el("div", "empty", "No reports."));
    reports.forEach((r) => parts.push(row(r.title, day(r.created_at), null, () => openReport(r.id))));

    parts.push(button("New report about " + p.name, "ghost-btn wide", () => {
      $("w-subject").value = p.citizenid;
      show("write");
    }));
    view.replaceChildren(...parts);
  }

  function openReport(id) {
    ask("read", [id], (res) => {
      if (!res.ok) return toast(res.error, false);
      const r = res.report;
      $("view-report").replaceChildren(
        el("div", "row-title", r.title),
        el("div", "row-sub", day(r.created_at)),
        el("div", "panel report-body", r.body)
      );
      show("report");
    });
  }

  function loadReports() {
    const list = $("reports");
    ask("reports", [], (res) => {
      if (!res.ok) return empty(list, res.error);
      const reports = asList(res.reports);
      if (reports.length === 0) return empty(list, "No reports yet.");
      list.replaceChildren(...reports.map((r) =>
        row(r.title, [day(r.at), r.author && "by " + r.author, r.subject && "about " + r.subject].filter(Boolean).join(" · "), null, () => openReport(r.id))));
    });
  }

  function closeScreen() {
    $("screen").classList.add("hidden");
    post("close", {});
  }

  function handle(msg) {
    if (!msg || typeof msg !== "object") return;
    if (msg.action === "open") {
      $("officer").textContent = msg.data.officer || "";
      $("screen").classList.remove("hidden");
      show("people");
      $("people-q").focus();
    } else if (msg.action === "close") {
      $("screen").classList.add("hidden");
    } else if (msg.action === "result" && msg.data) {
      const done = waiting[msg.data.tag];
      delete waiting[msg.data.tag];
      if (done) done(msg.data.res || { ok: false, error: "no answer" });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => show(t.dataset.view)));
    $("close").addEventListener("click", closeScreen);
    $("people-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const list = $("people");
      ask("search", [$("people-q").value], (res) => {
        if (!res.ok) return empty(list, res.error);
        const people = asList(res.people);
        if (people.length === 0) return empty(list, "Nobody found.");
        list.replaceChildren(...people.map((p) => row(p.name, p.citizenid + " · " + p.job, warrantsPill(p.warrants), () => openPerson(p.citizenid))));
      });
    });
    $("plate-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const list = $("plate");
      ask("plate", [$("plate-q").value], (res) => {
        if (!res.ok) return empty(list, res.error);
        const v = res.vehicle;
        list.replaceChildren(row(v.plate + " · " + v.model, "Owner " + v.owner + " · " + v.state, warrantsPill(v.warrants), () => openPerson(v.citizenid)));
      });
    });
    $("w-save").addEventListener("click", () => {
      const title = $("w-title").value.trim();
      const body = $("w-body").value.trim();
      const subject = $("w-subject").value.trim().toUpperCase();
      if (title.length < 2 || body.length < 2) return toast("Add a title and what happened", false);
      ask("report", [title, body, subject || null], (res) => {
        toast(res.ok ? "Report saved" : res.error, res.ok);
        if (res.ok) {
          $("w-title").value = "";
          $("w-body").value = "";
          $("w-subject").value = "";
          show("reports");
        }
      });
    });
  });

  document.addEventListener("keydown", (e) => {
    if ((e.key === "Escape" || e.key === "F9") && !$("screen").classList.contains("hidden")) {
      e.preventDefault();
      closeScreen();
    }
  });

  window.addEventListener("message", (event) => {
    if (event.origin !== window.location.origin && event.origin !== ORIGIN) return;
    if (event.source !== window.parent) return;
    handle(event.data);
  });
  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.addEventListener("message", (event) => handle(event.data));
  }

  // Preview with made-up data: open the page with ?preview in a browser.
  if (/[?&]preview/.test(window.location.search)) {
    const now = Date.now() / 1000;
    ask = function (what, args, done) {
      const people = [{ citizenid: "4QX81ZTA", name: "Milo Brandt", dob: "1993-09-09", job: "unemployed", warrants: 1 },
        { citizenid: "8MM20KRL", name: "Mila Brook", dob: "1990-02-11", job: "mechanic", warrants: 0 }];
      const answers = {
        search: { ok: true, people: people },
        person: { ok: true, person: { citizenid: "4QX81ZTA", name: "Milo Brandt", dob: "1993-09-09", sex: "m", height: 181, job: "unemployed", phone: "555-0142", jailedUntil: 0 },
          warrants: [{ id: 3, reason: "Failure to appear", created_at: now - 86400 }],
          vehicles: [{ plate: "4QX81ZTA", model: "Sanchez", state: "out" }],
          reports: [{ id: 9, title: "Traffic stop", created_at: now - 7200 }] },
        plate: { ok: true, vehicle: { plate: "4QX81ZTA", model: "Sanchez", state: "out", owner: "Milo Brandt", citizenid: "4QX81ZTA", warrants: 1 } },
        reports: { ok: true, reports: [{ id: 9, title: "Traffic stop", at: now - 7200, author: "Rosa Vance", subject: "Milo Brandt" }] },
        read: { ok: true, report: { id: 9, title: "Traffic stop", body: "Stopped on Harbor Road at 80 in a 40.\nFined $450.", created_at: now - 7200 } },
      };
      done(answers[what] || { ok: true });
    };
    document.addEventListener("DOMContentLoaded", () => {
      handle({ action: "open", data: { officer: "Officer Rosa Vance" } });
      const view = (/[?&]preview=(\w+)/.exec(window.location.search) || [])[1];
      if (view === "people") $("people-form").requestSubmit();
      if (view === "person") openPerson("4QX81ZTA");
      if (view === "plates") { show("plates"); $("plate-q").value = "4QX81ZTA"; $("plate-form").requestSubmit(); }
      if (view === "reports") show("reports");
      if (view === "write") show("write");
    });
  }
})();
