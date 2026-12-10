// Passkeys and confirmations. The options come from the server with binary
// fields in base64url; the browser wants ArrayBuffers. Texts come from the
// data-* attributes of <body>, in the page's language.
(() => {
  const text = (k) => document.body.dataset[k] || "";
  const fromB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const toB64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const showError = (t) => {
    const p = document.getElementById("error");
    p.textContent = t;
    p.hidden = false;
    p.scrollIntoView({ block: "center" });
  };

  const call = async (path, body) => {
    const r = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: typeof body === "string" ? body : JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.message || "error " + r.status);
    return data;
  };

  const common = (c) => ({
    id: c.id,
    rawId: toB64(c.rawId),
    type: c.type,
    authenticatorAttachment: c.authenticatorAttachment || undefined,
    clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
  });

  const sign = async (options) => {
    const pk = options.publicKey;
    pk.challenge = fromB64(pk.challenge);
    (pk.allowCredentials || []).forEach((c) => (c.id = fromB64(c.id)));
    const c = await navigator.credentials.get({ publicKey: pk });
    return JSON.stringify({
      ...common(c),
      response: {
        clientDataJSON: toB64(c.response.clientDataJSON),
        authenticatorData: toB64(c.response.authenticatorData),
        signature: toB64(c.response.signature),
        userHandle: c.response.userHandle ? toB64(c.response.userHandle) : undefined,
      },
    });
  };

  const create = async (options) => {
    const pk = options.publicKey;
    pk.challenge = fromB64(pk.challenge);
    pk.user.id = fromB64(pk.user.id);
    (pk.excludeCredentials || []).forEach((c) => (c.id = fromB64(c.id)));
    // The server already asks for the PRF extension, which opens the vault.
    const c = await navigator.credentials.create({ publicKey: pk });
    return JSON.stringify({
      ...common(c),
      response: {
        clientDataJSON: toB64(c.response.clientDataJSON),
        attestationObject: toB64(c.response.attestationObject),
        transports: c.response.getTransports ? c.response.getTransports() : undefined,
      },
    });
  };

  const go = (path, notice) => (location.href = path + "?notice=" + encodeURIComponent(notice));

  // Notices: the one in the URL ("?notice=") fades away and leaves the URL,
  // so a reload does not bring it back; each is kept in this browser's
  // history, collapsed, with its time and page.
  const HISTORY_KEY = "notices";
  const readHistory = () => {
    try {
      return JSON.parse(localStorage.getItem(HISTORY_KEY)) || [];
    } catch (e) {
      return [];
    }
  };
  const notice = document.getElementById("notice");
  if (notice) {
    const list = readHistory();
    list.unshift({ t: Date.now(), text: notice.textContent, page: location.pathname });
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 100)));
    } catch (e) {}
    const url = new URL(location.href);
    url.searchParams.delete("notice");
    history.replaceState(null, "", url.pathname + url.search + url.hash);
    setTimeout(() => {
      notice.classList.add("fading");
      setTimeout(() => notice.remove(), 700);
    }, 8000);
  }

  // "Copy" buttons put their text on the clipboard (the authenticator
  // search, the command that reads a code, a query).
  document.addEventListener("click", async (ev) => {
    const button = ev.target.closest("button.copy");
    if (!button) return;
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      const before = button.textContent;
      button.textContent = text("copied");
      setTimeout(() => (button.textContent = before), 1500);
    } catch (e) {
      showError(text("copyFailed") + " " + e.message);
    }
  });

  // "View query": the client's SQL full screen, to review it whole.
  document.addEventListener("click", (ev) => {
    const open = ev.target.closest("button.view-query");
    if (open) open.parentElement.querySelector("dialog.query-full").showModal();
    const close = ev.target.closest("button.close-query");
    if (close) close.closest("dialog").close();
  });

  const historyBox = document.getElementById("history");
  if (historyBox) {
    const list = readHistory();
    if (list.length) {
      const ol = historyBox.querySelector("ol");
      const two = (n) => String(n).padStart(2, "0");
      list.forEach((a) => {
        const d = new Date(a.t);
        const li = document.createElement("li");
        const when = document.createElement("time");
        when.dateTime = d.toISOString();
        when.textContent = two(d.getDate()) + "/" + two(d.getMonth() + 1) + " " + two(d.getHours()) + ":" + two(d.getMinutes());
        li.append(when, document.createTextNode((a.text || a.texto) + (a.page && a.page !== "/" ? " · " + a.page : "")));
        ol.append(li);
      });
      historyBox.hidden = false;
    }
  }

  // While a passkey is being asked for, the live list is not replaced.
  let busy = false;

  // Request page: choosing a duration only marks it; the "Approve" button
  // grants, saying for how long, before asking for the passkey.
  const approve = document.getElementById("approve");
  if (approve) {
    const durations = [...document.querySelectorAll("button.duration")];
    // One row of durations for everything ("all"), or, when the request
    // has credentials that only read and others that can change something,
    // one row for each ("read", "write"). picked is the choice of each row.
    const durationRows = [...document.querySelectorAll(".durations")];
    const split = durationRows.length > 1;
    const picked = {};
    // With several credentials (one or more requests of the same client),
    // each has three choices: grant, keep open (stays waiting, unanswered)
    // or deny. Only a granted one asks for its one-time code.
    const radios = [...document.querySelectorAll("input.choice")];
    const credentials = [...new Set(radios.map((r) => r.dataset.credential))];
    const choiceOf = (c) => (radios.find((r) => r.dataset.credential === c && r.checked) || {}).value || "grant";
    const marked = (v) => credentials.filter((c) => choiceOf(c) === v);
    const kindOf = (c) => {
      const r = radios.find((r) => r.dataset.credential === c);
      return r && r.closest(".req-secret").classList.contains("read") ? "read" : "write";
    };
    // The rows that count: those of the accesses with something granted.
    const needed = () => (split ? [...new Set(marked("grant").map(kindOf))] : ["all"]);
    const why = document.getElementById("why");
    const denyButton = document.getElementById("deny-button");
    const denyForm = document.getElementById("deny");
    const ids = denyForm ? [...denyForm.querySelectorAll("input[name=id]")].map((i) => i.value) : [];
    // Each prefix group, and each section (read, write), sets every
    // credential under it, nested groups included, and shows the choice
    // they share, or none when they differ.
    const groups = [...document.querySelectorAll(".group-choice")];
    const under = (g) => [...g.closest(".prefix-group, .access-section").querySelectorAll("input.choice")];
    groups.forEach((g) =>
      g.querySelectorAll("button[data-set]").forEach((b) =>
        b.addEventListener("click", () => {
          under(g).forEach((r) => (r.checked = r.value === b.dataset.set));
          update();
        }),
      ),
    );
    const update = () => {
      document.querySelectorAll(".req-secret").forEach((card) => {
        const r = card.querySelector("input.choice");
        const v = r ? choiceOf(r.dataset.credential) : "grant";
        card.classList.toggle("left-out", v === "deny");
        card.classList.toggle("kept", v === "keep");
        card.querySelectorAll("input.code").forEach((i) => (i.disabled = v !== "grant"));
      });
      groups.forEach((g) => {
        const values = new Set(under(g).filter((r) => r.checked).map((r) => r.value));
        const same = values.size === 1 ? [...values][0] : "";
        g.querySelectorAll("button[data-set]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.set === same)));
        // Mixed: the group's choice is greyed out.
        g.classList.toggle("partial", !same);
      });
      const total = credentials.length;
      const n = total ? marked("grant").length : 1;
      const kept = marked("keep").length;
      const refused = marked("deny").length;
      if (denyButton) {
        denyButton.disabled = total > 0 && kept === total;
        denyButton.textContent =
          total > 0 && kept === total
            ? text("allKept")
            : kept
              ? text("denySome").replace("%d", total - kept).replace("%d", kept)
              : text("denyLabel");
      }
      const need = needed();
      durationRows.forEach((row) => {
        const unused = split && !need.includes(row.dataset.for);
        row.classList.toggle("unused", unused);
        const title = row.previousElementSibling;
        if (title && title.classList.contains("duration-label")) title.classList.toggle("unused", unused);
      });
      const ready = need.length > 0 && need.every((k) => picked[k]);
      // Two durations to say: read and write granted, for different times.
      const two = ready && need.length === 2 && picked.read.seconds !== picked.write.seconds;
      const label = ready ? picked[need[0]].label : "";
      // A refusal text with nothing to deny means a refusal: "Approve" is
      // locked so it is not tapped by mistake. With something marked deny
      // the text is for those.
      const refusing = why && why.value.trim() && refused === 0 && kept === 0;
      if (refusing) {
        approve.textContent = text("hasWhy");
        approve.disabled = true;
      } else if (n === 0) {
        approve.textContent = text("markOne");
        approve.disabled = true;
      } else if (!ready) {
        approve.textContent = text("chooseDuration");
        approve.disabled = true;
      } else if (two) {
        approve.textContent =
          n < total
            ? text("approveTwoSome").replace("%d", n).replace("%d", total).replace("%s", picked.read.label).replace("%s", picked.write.label)
            : text("approveTwo").replace("%s", picked.read.label).replace("%s", picked.write.label);
        approve.disabled = false;
      } else {
        approve.textContent =
          total && n < total
            ? text("approveSome").replace("%d", n).replace("%d", total).replace("%s", label)
            : text("approveLabel").replace("%s", label);
        approve.disabled = false;
      }
    };
    radios.forEach((r) => r.addEventListener("change", update));
    if (why) why.addEventListener("input", update);
    // Denying leaves the credentials kept open waiting.
    if (denyForm)
      denyForm.addEventListener("submit", () => {
        denyForm.querySelectorAll("input[name=keep]").forEach((i) => i.remove());
        marked("keep").forEach((c) => {
          const i = document.createElement("input");
          i.type = "hidden";
          i.name = "keep";
          i.value = c;
          denyForm.append(i);
        });
      });
    const choose = (button) => {
      const row = button.closest(".durations");
      row.querySelectorAll("button.duration").forEach((b) => b.classList.toggle("chosen", b === button));
      picked[row.dataset.for] = { seconds: Number(button.dataset.seconds), label: button.dataset.label };
      update();
    };
    durations.forEach((b) => b.addEventListener("click", () => choose(b)));
    // The duration suggested comes chosen, in each row.
    durations.filter((b) => b.classList.contains("chosen")).forEach(choose);
    update();

    approve.addEventListener("click", async () => {
      const need = needed();
      if (busy || !need.length || !need.every((k) => picked[k])) return;
      busy = true;
      approve.disabled = true;
      try {
        // One-time codes typed for this request, by credential.
        const codes = {};
        document.querySelectorAll("input.code").forEach((i) => {
          if (!i.disabled) codes[i.dataset.credential] = i.value.trim();
        });
        // "seconds" is of what only reads, or of everything; what can
        // change something has "seconds_write" when it has a row of its own.
        const body = { request: approve.dataset.request, requests: ids, seconds: picked[need.includes("read") ? "read" : need[0]].seconds, codes };
        if (need.includes("write")) body.seconds_write = picked.write.seconds;
        // The lists go only when not everything is granted.
        if (credentials.length && marked("grant").length < credentials.length) {
          body.only = marked("grant");
          body.keep = marked("keep");
          if (marked("deny").length) {
            // The refusal text is for those denied.
            if (why && why.value.trim()) body.why = why.value.trim();
            // Unchecked "keep in cooldown": those denied may be asked again.
            const quarantine = document.getElementById("quarantine");
            if (quarantine && !quarantine.checked) body.no_cooldown = true;
          }
        }
        const begin = await call("/approve/begin", body);
        const signature = await sign(begin.options);
        const end = await call("/approve/finish?token=" + encodeURIComponent(begin.token), signature);
        go("/", end.notice);
      } catch (e) {
        showError(text("notApproved") + " " + e.message);
        update();
      } finally {
        busy = false;
      }
    });
  }

  // Live: waiting requests, grants in force and cooldowns. The part is
  // fetched every 3 seconds, also with the tab in the background. On the
  // home page it replaces the list when it changes; on every page it keeps
  // the tab title up to date (waiting requests, sealed vault), so that a tab
  // left on another screen, such as the vault after opening it, still shows
  // that something is waiting.
  {
    const live = document.getElementById("live");
    // The server already sends the title with the count; the base has none.
    const title = document.title.replace(/^(\(\d+\) )?(\[[^\]]*\] )?/, "");
    let last = null;
    const mark = (root) => {
      const n = root.querySelectorAll(".pending.summary-card").length;
      const sealed = !!root.querySelector(".notice-sealed");
      document.title = (n ? "(" + n + ") " : "") + (sealed ? "[" + text("sealedTag") + "] " : "") + title;
    };
    const refresh = async () => {
      // Also in the background: that is when the title matters.
      if (busy) return;
      // A one-time code being typed must not vanish with the list.
      if (live && [...live.querySelectorAll("input.code")].some((i) => i.value || i === document.activeElement)) return;
      try {
        const r = await fetch("/live", { headers: { Accept: "text/plain" } });
        if (r.status === 401) {
          // The login expired: the home page reloads into the login; other
          // pages keep what is being done there.
          if (live) location.reload();
          return;
        }
        if (!r.ok) return;
        const part = await r.text();
        if (busy || part === last) return;
        last = part;
        if (!live) {
          const doc = new DOMParser().parseFromString("<div>" + part + "</div>", "text/html");
          mark(doc.body);
          return;
        }
        // What was open for reading stays open after the swap.
        const open = [...live.querySelectorAll("details[open][data-key]")].map((d) => d.dataset.key);
        live.innerHTML = part;
        live.querySelectorAll("details[data-key]").forEach((d) => {
          if (open.includes(d.dataset.key)) d.open = true;
        });
        mark(live);
      } catch (e) {
        // No network: try again next time.
      }
    };
    if (live) mark(live);
    else refresh();
    // The tick comes from a worker, which the browser does not slow down in
    // a background tab; without a worker, a plain timer.
    try {
      new Worker("/static/tick.js").onmessage = refresh;
    } catch (e) {
      setInterval(refresh, 3000);
    }
    document.addEventListener("visibilitychange", refresh);
  }

  // Passkey registration, on /passkey.
  const register = document.getElementById("register");
  if (register)
    register.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const button = register.querySelector("button");
      button.disabled = true;
      try {
        const begin = await call("/passkey/register/begin", { code: register.code.value.trim() });
        const created = await create(begin.options);
        const end = await call(
          "/passkey/register/finish?token=" + encodeURIComponent(begin.token) + "&name=" + encodeURIComponent(register.name.value),
          created
        );
        go("/passkey", end.notice);
      } catch (e) {
        showError(text("notRegistered") + " " + e.message);
        button.disabled = false;
      }
    });

  document.addEventListener("submit", (ev) => {
    const f = ev.target.closest("form[data-confirm]");
    if (f && !confirm(f.dataset.confirm)) ev.preventDefault();
  });
})();
