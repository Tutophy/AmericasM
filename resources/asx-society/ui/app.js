"use strict";

// Boss menu. Shows what the server sends; every change goes back to the server.
(function () {
  const ORIGIN = "https://americasm-nui.local";
  const TITLES = { staff: "Staff", wages: "Wages", money: "Money" };
  const state = { data: null, busy: false };
  let reqId = 1;
  let toastTimer = 0;
  const $ = (id) => document.getElementById(id);
  const money = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 0 });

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

  function el(tag, cls, text) {
    const node = document.createElement(tag);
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

  function button(text, cls, onClick) {
    const b = el("button", "btn " + cls, text);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  function rankSelect(below, selected) {
    const s = el("select", "select");
    asList(state.data.ranks).filter((r) => r.grade < below).forEach((r) => {
      const o = el("option", "", r.label);
      o.value = String(r.grade);
      if (r.grade === selected) o.selected = true;
      s.appendChild(o);
    });
    return s;
  }

  function rankLabel(grade) {
    const r = asList(state.data.ranks).find((x) => x.grade === grade);
    return r ? r.label : "Rank " + grade;
  }

  function act(callback, payload) {
    if (state.busy) return;
    state.busy = true;
    document.querySelectorAll(".btn").forEach((b) => (b.disabled = true));
    post(callback, payload);
    setTimeout(() => setBusy(false), 5000);
  }

  function setBusy(on) {
    state.busy = on;
    document.querySelectorAll(".btn").forEach((b) => (b.disabled = on));
  }

  function render() {
    const d = state.data;
    $("company").textContent = d.company.label;
    $("balance").textContent = money.format(d.company.balance);
    const staff = asList(d.staff);
    const ranks = asList(d.ranks);
    const history = asList(d.history);
    $("h-grade").replaceChildren(...Array.from(rankSelect(d.me.grade, 0).children));
    $("staff-count").textContent = String(staff.length);

    $("staff").replaceChildren(...staff.map((p) => {
      const row = el("div", "row");
      const who = el("div");
      const name = el("div", "who");
      name.appendChild(el("span", "dot" + (p.onduty ? " on" : "")));
      name.appendChild(document.createTextNode(p.name));
      who.appendChild(name);
      who.appendChild(el("div", "bill-sub", (p.online ? (p.onduty ? "On duty" : "Off duty") : "Away") + " · " + p.citizenid));
      row.appendChild(who);
      if (p.citizenid === d.me.citizenid || p.grade >= d.me.grade) {
        row.appendChild(el("div", "bill-sub", rankLabel(p.grade)));
        row.appendChild(el("div"));
      } else {
        const sel = rankSelect(d.me.grade, p.grade);
        sel.addEventListener("change", () => act("rank", { citizenid: p.citizenid, grade: Number(sel.value) }));
        row.appendChild(sel);
        row.appendChild(button("Let go", "danger-btn small-btn", () => {
          if (row.dataset.confirm) return act("fire", { citizenid: p.citizenid });
          row.dataset.confirm = "1";
          row.lastChild.textContent = "Confirm";
        }));
      }
      return row;
    }));

    $("wage-note").textContent = "Paid from the company account every " + d.paydayMinutes + " minutes to staff on duty.";
    $("wages").replaceChildren(...ranks.map((r) => {
      const row = el("div", "wage-row");
      row.appendChild(el("div", "who", r.label));
      const input = el("input", "input");
      input.type = "number";
      input.min = "0";
      input.max = String(d.maxWage);
      input.step = "1";
      input.value = String(r.wage);
      row.appendChild(input);
      row.appendChild(button("Save", "ghost-btn small-btn", () => act("wage", { grade: r.grade, wage: Math.floor(Number(input.value) || 0) })));
      return row;
    }));

    const list = $("history");
    list.replaceChildren(...history.map((t) => {
      const li = el("li", "tx");
      const incoming = t.kind === "deposit" || t.kind === "transfer_in";
      li.appendChild(el("div", "tx-title", t.note || t.kind));
      li.appendChild(el("div", "tx-amount" + (incoming ? " in" : ""), (incoming ? "+" : "−") + money.format(t.amount)));
      li.appendChild(el("div", "tx-sub", new Date((t.created_at || 0) * 1000).toLocaleString("en-US", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })));
      li.appendChild(el("div", "tx-balance", "Balance " + money.format(t.balance_after)));
      return li;
    }));
    if (history.length === 0) list.appendChild(el("li", "empty", "No company transactions yet."));
  }

  function show(view) {
    document.querySelectorAll(".tab[data-view]").forEach((t) => t.classList.toggle("active", t.dataset.view === view));
    Object.keys(TITLES).forEach((v) => $("view-" + v).classList.toggle("hidden", v !== view));
    $("view-title").textContent = TITLES[view];
  }

  function handle(msg) {
    if (!msg || typeof msg !== "object") return;
    const data = msg.data || {};
    if (msg.action === "open") {
      state.data = data;
      $("screen").classList.remove("hidden");
      render();
      show("staff");
    } else if (msg.action === "close") {
      $("screen").classList.add("hidden");
    } else if (msg.action === "result") {
      setBusy(false);
      if (data.company) {
        state.data = data;
        render();
      }
      if (data.ok) {
        toast("Saved", true);
        $("h-target").value = "";
      } else {
        toast(data.error === "busy" ? "The server is busy. Try again in a moment." : data.error || "That did not work", false);
      }
    }
  }

  function closeScreen() {
    post("close");
    $("screen").classList.add("hidden");
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".tab[data-view]").forEach((t) => t.addEventListener("click", () => show(t.dataset.view)));
    $("storage").addEventListener("click", () => post("storage"));
    $("close").addEventListener("click", closeScreen);
    $("h-send").addEventListener("click", () => {
      const target = Math.floor(Number($("h-target").value) || 0);
      if (target < 1) return toast("Enter their player ID", false);
      act("hire", { target: target, grade: Number($("h-grade").value) });
    });
  });

  document.addEventListener("keydown", (e) => {
    if ((e.key === "Escape" || e.key === "F6") && !$("screen").classList.contains("hidden")) {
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

  const preview = /[?&]preview(=(\w+))?/.exec(window.location.search);
  if (preview) {
    const now = Date.now() / 1000;
    document.addEventListener("DOMContentLoaded", () => {
      handle({ action: "open", data: {
        company: { name: "police", label: "Police", balance: 182400 },
        me: { citizenid: "K4T9QZ2M", grade: 4 },
        ranks: [
          { grade: 0, label: "Cadet", wage: 400 }, { grade: 1, label: "Officer", wage: 550 }, { grade: 2, label: "Sergeant", wage: 700 },
          { grade: 3, label: "Lieutenant", wage: 850 }, { grade: 4, label: "Chief", wage: 1000, boss: true },
        ],
        staff: [
          { citizenid: "K4T9QZ2M", name: "Alice Moreau", grade: 4, online: true, onduty: true },
          { citizenid: "M7HQ2PLX", name: "Dana Reyes", grade: 2, online: true, onduty: true },
          { citizenid: "B2NC8WEA", name: "Tom Kane", grade: 1, online: true, onduty: false },
          { citizenid: "Q9TR4KLM", name: "Lee Park", grade: 0, online: false, onduty: false },
        ],
        history: [
          { kind: "deposit", amount: 450, balance_after: 182400, note: "Bill #418 · Speeding", created_at: now - 900 },
          { kind: "withdraw", amount: 700, balance_after: 181950, note: "Wage · Police", created_at: now - 1800 },
        ],
        paydayMinutes: 15, maxWage: 10000,
      } });
      if (preview[2]) show(preview[2]);
    });
  }
})();
