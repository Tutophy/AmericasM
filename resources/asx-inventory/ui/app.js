"use strict";

// Inventory screen. Shows what the server sent and posts move/use intents; it never changes
// counts itself. Builds DOM nodes directly (no innerHTML).
(function () {
  const ORIGIN = "https://americasm-nui.local";
  const state = { player: null, other: null, hotbar: 5, selected: null, drag: null, pending: false };
  let reqId = 1;
  let toastTimer = 0;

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

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function kg(grams) {
    return (Math.round((Number(grams) || 0) / 100) / 10).toFixed(1) + " kg";
  }

  function iconGlyph(itemName, iconFile) {
    const box = el("div", "glyph");
    if (window.ASXIcons && typeof window.ASXIcons.createIcon === "function") {
      box.appendChild(window.ASXIcons.createIcon(itemName, iconFile));
    }
    return box;
  }

  function toast(text) {
    if (!text) return;
    const node = $("toast");
    node.textContent = String(text).charAt(0).toUpperCase() + String(text).slice(1);
    node.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.add("hidden"), 2600);
  }

  function bySlot(inv) {
    const map = {};
    for (const s of asList(inv && inv.slots)) {
      if (s && typeof s === "object") map[s.slot] = s;
    }
    return map;
  }

  function renderWeight(inv, textId, barId) {
    const ratio = inv.maxWeight > 0 ? inv.weight / inv.maxWeight : 0;
    $(textId).textContent = kg(inv.weight) + " / " + kg(inv.maxWeight);
    const bar = $(barId);
    bar.style.width = Math.min(100, ratio * 100) + "%";
    bar.classList.toggle("warn", ratio >= 0.75 && ratio < 0.95);
    bar.classList.toggle("full", ratio >= 0.95);
  }

  function renderGrid(inv, gridId, isPlayer) {
    const grid = $(gridId);
    grid.replaceChildren();
    const slots = bySlot(inv);
    for (let n = 1; n <= inv.maxSlots; n++) {
      const cell = el("div", "cell");
      cell.dataset.inv = inv.id;
      cell.dataset.slot = String(n);
      cell.setAttribute("role", "gridcell");
      if (isPlayer && n <= state.hotbar) {
        cell.classList.add("hotbar");
        cell.appendChild(el("span", "key", n));
      }
      const s = slots[n];
      if (s) {
        cell.classList.add("filled");
        cell.tabIndex = 0;
        cell.setAttribute("aria-label", s.label + ", " + s.count + (s.spoiled ? ", gone off" : ""));
        if (s.spoiled) cell.classList.add("spoiled");
        cell.appendChild(iconGlyph(s.item, s.icon));
        if (s.count > 1) cell.appendChild(el("span", "count", "x" + s.count));
        cell.appendChild(el("span", "label", s.label));
        if (state.selected && state.selected.inv === inv.id && state.selected.slot === n) cell.classList.add("selected");
      }
      grid.appendChild(cell);
    }
  }

  function render() {
    const p = state.player;
    if (!p) return;
    renderGrid(p, "player-grid", true);
    renderWeight(p, "player-weight", "player-bar");
    const o = state.other;
    $("other-panel").classList.toggle("hidden", !o);
    if (o) {
      $("other-kind").textContent = { stash: "Storage", trunk: "Trunk", glovebox: "Glovebox", drop: "Ground", society: "Company storage", property: "Home storage" }[o.kind] || "Storage";
      $("other-title").textContent = o.label;
      renderGrid(o, "other-grid", false);
      renderWeight(o, "other-weight", "other-bar");
    }
    renderDetail();
  }

  function itemAt(inv, slot) {
    const source = state.player && state.player.id === inv ? state.player : state.other;
    return source && source.id === inv ? bySlot(source)[slot] : null;
  }

  function renderDetail() {
    const sel = state.selected;
    const s = sel && itemAt(sel.inv, sel.slot);
    $("detail").classList.toggle("hidden", !s);
    if (!s) return;
    $("detail-name").textContent = s.label;
    const detailIcon = $("detail-icon");
    if (detailIcon && window.ASXIcons && typeof window.ASXIcons.createIcon === "function") {
      detailIcon.replaceChildren(window.ASXIcons.createIcon(s.item, s.icon));
    }
    const lines = [s.count + " × " + kg(s.weight) + " = " + kg(s.weight * s.count)];
    if (s.metadata && s.metadata.serial) lines.push("Serial " + s.metadata.serial);
    const fresh = freshness(s, sel.inv);
    if (fresh) lines.push(fresh);
    $("detail-meta").textContent = lines.join(" · ");
    const canUse = s.usable && sel.inv === state.player.id;
    $("detail-use").disabled = !canUse;
    $("detail-use").classList.toggle("hidden", !s.usable);
  }

  // How long food keeps, against the server clock the inventory was sent with.
  function freshness(s, inv) {
    if (s.spoiled) return "Gone off";
    const expires = s.metadata && Number(s.metadata.expires);
    if (!expires) return null;
    const source = state.player && state.player.id === inv ? state.player : state.other;
    const now = source && Number(source.now) ? Number(source.now) : Date.now() / 1000;
    const left = Math.max(0, Math.round((expires - now) / 60));
    if (left < 1) return "Goes off any moment";
    const h = Math.floor(left / 60), m = left % 60;
    const parts = [];
    if (h > 0) parts.push(h + " h");
    if (m > 0 || h === 0) parts.push(m + " min");
    return "Keeps " + parts.join(" ");
  }

  function amountFor(s, half) {
    if (half) return Math.max(1, Math.floor(s.count / 2));
    const n = Math.floor(Number($("amount").value) || 0);
    return n > 0 ? Math.min(n, s.count) : s.count;
  }

  function move(from, to, count) {
    if (state.pending) return;
    state.pending = true;
    document.querySelectorAll(".cell.filled").forEach((c) => c.classList.add("pending"));
    post("move", { fromId: from.inv, fromSlot: from.slot, toId: to.inv, toSlot: to.slot, count: count });
    // The server answers with "update" (and "settled"); this is only a fallback.
    setTimeout(settle, 3000);
  }

  function settle() {
    state.pending = false;
    document.querySelectorAll(".cell.pending").forEach((c) => c.classList.remove("pending"));
  }

  function use(slot) {
    post("use", { slot: slot });
  }

  // Dragging --------------------------------------------------------------------------------------

  function cellFrom(target) {
    const cell = target && target.closest ? target.closest(".cell") : null;
    return cell ? { node: cell, inv: cell.dataset.inv, slot: Number(cell.dataset.slot) } : null;
  }

  document.addEventListener("pointerdown", (e) => {
    if (e.button !== 0 || state.pending) return;
    const c = cellFrom(e.target);
    if (!c || !c.node.classList.contains("filled")) return;
    state.selected = { inv: c.inv, slot: c.slot };
    document.querySelectorAll(".cell.selected").forEach((n) => n.classList.remove("selected"));
    c.node.classList.add("selected");
    renderDetail();
    state.drag = { from: c, x: e.clientX, y: e.clientY, moved: false, half: e.shiftKey };
  });

  document.addEventListener("pointermove", (e) => {
    const d = state.drag;
    if (!d) return;
    if (!d.moved && Math.hypot(e.clientX - d.x, e.clientY - d.y) < 6) return;
    const ghost = $("ghost");
    if (!d.moved) {
      d.moved = true;
      ghost.replaceChildren(...Array.from(d.from.node.children).filter((n) => !n.classList.contains("key")).map((n) => n.cloneNode(true)));
      ghost.classList.remove("hidden");
    }
    ghost.style.left = e.clientX + "px";
    ghost.style.top = e.clientY + "px";
    document.querySelectorAll(".cell.target").forEach((n) => n.classList.remove("target"));
    const over = cellFrom(document.elementFromPoint(e.clientX, e.clientY));
    if (over) over.node.classList.add("target");
  });

  document.addEventListener("pointerup", (e) => {
    const d = state.drag;
    state.drag = null;
    $("ghost").classList.add("hidden");
    document.querySelectorAll(".cell.target").forEach((n) => n.classList.remove("target"));
    if (!d || !d.moved) return;
    const to = cellFrom(document.elementFromPoint(e.clientX, e.clientY));
    if (!to || (to.inv === d.from.inv && to.slot === d.from.slot)) return;
    const s = itemAt(d.from.inv, d.from.slot);
    if (s) move(d.from, to, amountFor(s, d.half || e.shiftKey));
  });

  document.addEventListener("dblclick", (e) => {
    const c = cellFrom(e.target);
    if (c && state.player && c.inv === state.player.id && c.node.classList.contains("filled")) use(c.slot);
  });

  document.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    const c = cellFrom(e.target);
    if (c && state.player && c.inv === state.player.id && c.node.classList.contains("filled")) use(c.slot);
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" || (e.key.toLowerCase() === "i" && e.target !== $("amount"))) {
      e.preventDefault();
      post("close");
      hide();
    }
  });

  document.addEventListener("DOMContentLoaded", () => {
    $("detail-use").addEventListener("click", () => {
      if (state.selected && state.player && state.selected.inv === state.player.id) use(state.selected.slot);
    });
  });

  function hide() {
    $("screen").classList.add("hidden");
    state.drag = null;
    state.selected = null;
    $("ghost").classList.add("hidden");
  }

  function handle(msg) {
    if (!msg || typeof msg !== "object") return;
    const data = msg.data || {};
    if (msg.action === "open") {
      if (window.ASXIcons && data.items) {
        window.ASXIcons.setItems(data.items);
      }
      state.player = data.player || state.player;
      state.other = data.other || null;
      state.hotbar = Number(data.hotbar) || 5;
      state.selected = null;
      settle();
      $("screen").classList.remove("hidden");
      render();
    } else if (msg.action === "update") {
      if (data.player) state.player = data.player;
      state.other = data.other || null;
      settle();
      render();
    } else if (msg.action === "settled") {
      settle();
    } else if (msg.action === "toast") {
      toast(msg.data);
    } else if (msg.action === "close") {
      hide();
    }
  }

  window.addEventListener("message", (event) => {
    if (event.origin !== window.location.origin && event.origin !== ORIGIN) return;
    if (event.source !== window.parent) return;
    handle(event.data);
  });
  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.addEventListener("message", (event) => handle(event.data));
  }

  // Preview outside the game: ?preview shows pockets, ?preview=stash adds an open stash.
  const preview = /[?&]preview(=(\w+))?/.exec(window.location.search);
  if (preview) {
    const it = (slot, item, label, count, weight, usable) => ({ slot, item, label, count, weight, stack: 20, usable: !!usable });
    const player = { id: "player:A", kind: "player", label: "Pockets", maxSlots: 40, maxWeight: 30000, weight: 10950, slots: [
      it(1, "phone", "Phone", 1, 200), it(2, "water", "Water", 3, 500, true), it(3, "bread", "Bread", 6, 150, true),
      it(4, "weapon_pistol", "Pistol", 1, 1100), it(5, "bandage", "Bandage", 4, 100, true), it(7, "lockpick", "Lockpick", 2, 100),
      it(8, "id_card", "ID Card", 1, 10), it(9, "fishing_rod", "Fishing Rod", 1, 1500), it(10, "pickaxe", "Pickaxe", 1, 2500),
      it(11, "repairkit", "Repair Kit", 2, 2500), it(12, "ammo_pistol", "Pistol Ammo", 48, 10), it(13, "gold_nugget", "Gold Nugget", 5, 50),
    ] };
    const other = preview[2] === "stash" ? { id: "stash:home", kind: "property", label: "Apartment Closet", maxSlots: 30, maxWeight: 200000, weight: 8900, slots: [
      it(1, "medkit", "First Aid Kit", 2, 1000), it(2, "fuelcan", "Fuel Can", 1, 4000), it(3, "weapon_flashlight", "Flashlight", 1, 400),
      it(4, "coffee", "Coffee", 1, 300), it(5, "fish", "Fish", 3, 600), it(6, "iron_ore", "Iron Ore", 2, 1500),
    ] } : null;
    handle({ action: "open", data: { player, other, hotbar: 5 } });
    state.selected = { inv: "player:A", slot: 2 };
    render();
  }
})();
