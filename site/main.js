(() => {
  "use strict";

  const BLOG_SLUGS = [
    "what-is-post-quantum-cryptography",
    "how-public-key-cryptography-works",
    "rsa-and-ecc-vs-pqc-algorithms",
    "harvest-now-decrypt-later",
    "nist-pqc-standards-fips-203-204-205",
    "lattice-cryptography-explained",
    "what-is-a-cbom",
    "cryptographic-inventory-cbom-and-unknowns",
    "crypto-agility",
    "hybrid-key-exchange-x25519mlkem768",
    "probing-hybrid-pqc-tls-and-ssh",
    "pqc-certificates-and-pki",
    "pqc-migration-roadmap",
    "compliance-timelines-ir-8547-eo-14412",
    "ci-baselines-and-continuous-pqc-gates",
  ];

  const prefersReducedMotion = () =>
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const liveRegion = document.getElementById("copy-status");
  const toastEl = document.getElementById("toast-pill");
  const toastTextEl = document.getElementById("toast-text");
  const toastCloseBtn = document.getElementById("toast-close");
  let toastTimer = 0;

  function announce(message) {
    if (!liveRegion) return;
    liveRegion.textContent = "";
    window.requestAnimationFrame(() => {
      liveRegion.textContent = message;
    });
  }

  function showToast(message) {
    if (!toastEl || !toastTextEl) return;
    toastTextEl.textContent = message;
    toastEl.hidden = false;
    window.clearTimeout(toastTimer);

    if (typeof gsap !== "undefined" && !prefersReducedMotion()) {
      gsap.fromTo(
        toastEl,
        { y: 12, autoAlpha: 0, scale: 0.98 },
        {
          y: 0,
          autoAlpha: 1,
          scale: 1,
          duration: 0.25,
          ease: "power2.out",
          clearProps: "transform",
          overwrite: true,
        }
      );
    }

    toastTimer = window.setTimeout(hideToast, 2800);
  }

  function hideToast() {
    if (!toastEl || toastEl.hidden) return;
    window.clearTimeout(toastTimer);
    if (typeof gsap !== "undefined" && !prefersReducedMotion()) {
      gsap.to(toastEl, {
        y: -8,
        autoAlpha: 0,
        duration: 0.15,
        ease: "power2.in",
        overwrite: true,
        onComplete: () => {
          toastEl.hidden = true;
        },
      });
    } else {
      toastEl.hidden = true;
    }
  }

  if (toastCloseBtn) {
    toastCloseBtn.addEventListener("click", hideToast);
  }

  function triggerVibrate() {
    if (typeof navigator !== "undefined" && typeof navigator.vibrate === "function") {
      try {
        navigator.vibrate(8);
      } catch {
        // Ignore on unsupported browsers
      }
    }
  }

  function spawnHapticRing(target, event) {
    if (prefersReducedMotion()) return;
    const rect = target.getBoundingClientRect();
    if (!rect.width || !rect.height) return;

    const ring = document.createElement("span");
    ring.className = "haptic-ring";
    const size = Math.max(rect.width, rect.height);
    const hasCoords = event && typeof event.clientX === "number" && event.clientX !== 0;
    const x = hasCoords ? event.clientX - rect.left : rect.width / 2;
    const y = hasCoords ? event.clientY - rect.top : rect.height / 2;

    ring.style.width = `${size}px`;
    ring.style.height = `${size}px`;
    ring.style.left = `${x}px`;
    ring.style.top = `${y}px`;
    target.appendChild(ring);

    if (typeof gsap !== "undefined") {
      gsap.fromTo(
        ring,
        { scale: 0.25, opacity: 0.28 },
        {
          scale: 1.9,
          opacity: 0,
          duration: 0.38,
          ease: "power2.out",
          onComplete: () => ring.remove(),
        }
      );
    } else {
      window.setTimeout(() => ring.remove(), 320);
    }
  }

  /* UI sound: tiny synthesized tones, no audio files. Off switch persists. */
  const SOUND_KEY = "vantage-sound";
  const sound = {
    ctx: null,
    enabled: (() => {
      try {
        return window.localStorage.getItem(SOUND_KEY) !== "off";
      } catch {
        return true;
      }
    })(),
  };

  function playTones(notes) {
    if (!sound.enabled) return;
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    if (!sound.ctx) sound.ctx = new Ctx();
    const ctx = sound.ctx;
    if (ctx.state === "suspended") ctx.resume();
    const start = ctx.currentTime;
    notes.forEach(({ freq, at = 0, dur = 0.07, gain = 0.035, type = "sine" }) => {
      const osc = ctx.createOscillator();
      const amp = ctx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freq, start + at);
      amp.gain.setValueAtTime(0.0001, start + at);
      amp.gain.exponentialRampToValueAtTime(gain, start + at + 0.008);
      amp.gain.exponentialRampToValueAtTime(0.0001, start + at + dur);
      osc.connect(amp).connect(ctx.destination);
      osc.start(start + at);
      osc.stop(start + at + dur + 0.02);
    });
  }

  const playClick = () => playTones([{ freq: 440, dur: 0.05, type: "triangle", gain: 0.03 }]);
  const playCopy = () =>
    playTones([
      { freq: 660, dur: 0.07 },
      { freq: 990, at: 0.07, dur: 0.12 },
    ]);

  function initSoundToggle() {
    const actions = document.querySelector(".nav-actions");
    if (!actions) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "sound-toggle";
    btn.innerHTML =
      '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">' +
      '<path d="M4 9.5v5h3.5L12 18.5v-13L7.5 9.5H4Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" />' +
      '<path class="sound-toggle__waves" d="M15.5 9a4 4 0 0 1 0 6M18 6.5a7.5 7.5 0 0 1 0 11" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />' +
      '<path class="sound-toggle__mute" d="M15 9.5l5 5m0-5-5 5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />' +
      "</svg>";
    const sync = () => {
      btn.setAttribute("aria-pressed", String(sound.enabled));
      btn.setAttribute("aria-label", sound.enabled ? "Turn interface sounds off" : "Turn interface sounds on");
      btn.title = sound.enabled ? "Sounds on" : "Sounds off";
    };
    btn.addEventListener("click", () => {
      sound.enabled = !sound.enabled;
      try {
        window.localStorage.setItem(SOUND_KEY, sound.enabled ? "on" : "off");
      } catch {
        // Preference just won't persist
      }
      sync();
      playClick();
    });
    sync();
    actions.prepend(btn);
  }

  function initHaptics() {
    document.addEventListener("click", (event) => {
      const clickable = event.target.closest(
        "a[href], button, [role='tab'], [data-haptic], .blog-card, .finding-row"
      );
      // Copy buttons play their own confirmation sound once the copy succeeds.
      if (clickable && !clickable.disabled && !clickable.closest("[data-copy]")) playClick();

      const target = event.target.closest(
        "[data-haptic], .btn, .copy-btn, .finding-row, .filter-pill, .blog-card, .insights-spotlight, .hero-spec-btn, .algo-explorer__tab, .cli-opt-pill"
      );
      if (!target || target.disabled) return;
      triggerVibrate();
      spawnHapticRing(target, event);
    });
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fall back below
      }
    }

    const helper = document.createElement("textarea");
    helper.value = text;
    helper.setAttribute("readonly", "");
    helper.style.position = "fixed";
    helper.style.opacity = "0";
    helper.style.pointerEvents = "none";
    document.body.appendChild(helper);
    helper.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    document.body.removeChild(helper);
    return ok;
  }

  async function handleCopyTrigger(btn) {
    const text = btn.getAttribute("data-copy") || "";
    if (!text) return;
    const ok = await copyText(text);
    if (!ok) {
      announce("Unable to copy command to clipboard.");
      showToast("Unable to copy to clipboard");
      return;
    }

    triggerVibrate();
    playCopy();
    btn.setAttribute("data-copied", "true");
    const pill = btn.closest(".install-pill");
    if (pill) pill.setAttribute("data-copied", "true");

    const textSpan = btn.querySelector("[data-copy-text]");
    const originalText = textSpan ? textSpan.textContent : "";
    if (textSpan) textSpan.textContent = "Copied";

    const label = btn.getAttribute("data-copy-label") || "command";
    announce(`Copied ${label} to clipboard.`);
    showToast(`Copied ${label}`);

    window.clearTimeout(btn._copyResetTimer);
    btn._copyResetTimer = window.setTimeout(() => {
      btn.removeAttribute("data-copied");
      if (pill) pill.removeAttribute("data-copied");
      if (textSpan && originalText) textSpan.textContent = originalText;
    }, 2000);
  }

  function initCopyButtons() {
    document.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-copy]");
      if (!btn) return;
      handleCopyTrigger(btn);
    });
  }

  function initWorkbenchTabs() {
    const tablist = document.querySelector('.workbench [role="tablist"]');
    if (!tablist) return;

    const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
    const panels = tabs
      .map((tab) => document.getElementById(tab.getAttribute("aria-controls")))
      .filter(Boolean);
    const indicator = tablist.querySelector(".tab-indicator");

    function moveIndicator(activeTab, immediate) {
      if (!indicator || !activeTab) return;
      const listRect = tablist.getBoundingClientRect();
      const tabRect = activeTab.getBoundingClientRect();
      const offsetX = tabRect.left - listRect.left + tablist.scrollLeft;
      const width = tabRect.width;

      if (typeof gsap !== "undefined") {
        gsap.to(indicator, {
          x: offsetX,
          scaleX: width,
          duration: immediate || prefersReducedMotion() ? 0 : 0.28,
          ease: "power3.out",
          overwrite: true,
        });
      } else {
        indicator.style.transform = `translateX(${offsetX}px) scaleX(${width})`;
      }
    }

    function activateTab(nextTab, focusTab = false) {
      const targetId = nextTab.getAttribute("aria-controls");
      tabs.forEach((tab) => {
        const isSelected = tab === nextTab;
        tab.setAttribute("aria-selected", String(isSelected));
        tab.setAttribute("tabindex", isSelected ? "0" : "-1");
      });

      panels.forEach((panel) => {
        const show = panel.id === targetId;
        panel.hidden = !show;
        if (show && typeof gsap !== "undefined" && !prefersReducedMotion()) {
          gsap.fromTo(
            panel,
            { opacity: 0, y: 4 },
            {
              opacity: 1,
              y: 0,
              duration: 0.22,
              ease: "power2.out",
              clearProps: "transform,opacity",
              overwrite: true,
            }
          );
        }
      });

      moveIndicator(nextTab, false);
      if (focusTab) nextTab.focus();
    }

    tabs.forEach((tab, index) => {
      tab.addEventListener("click", () => activateTab(tab, false));
      tab.addEventListener("keydown", (event) => {
        let nextIndex = null;
        if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
        else if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
        else if (event.key === "Home") nextIndex = 0;
        else if (event.key === "End") nextIndex = tabs.length - 1;
        if (nextIndex !== null) {
          event.preventDefault();
          activateTab(tabs[nextIndex], true);
        }
      });
    });

    const initialTab = tabs.find((t) => t.getAttribute("aria-selected") === "true") || tabs[0];
    if (initialTab) moveIndicator(initialTab, true);

    window.addEventListener("resize", () => {
      const current = tabs.find((t) => t.getAttribute("aria-selected") === "true") || tabs[0];
      if (current) moveIndicator(current, true);
    });

    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => {
        const current = tabs.find((t) => t.getAttribute("aria-selected") === "true") || tabs[0];
        if (current) moveIndicator(current, true);
      });
    }

    document.querySelectorAll("[data-activate-tab]").forEach((trigger) => {
      trigger.addEventListener("click", () => {
        const tabId = trigger.getAttribute("data-activate-tab");
        const targetTab = tabId ? document.getElementById(tabId) : null;
        if (targetTab) activateTab(targetTab, false);
      });
    });
  }

  function animateDialogOpen(dialog) {
    if (typeof gsap !== "undefined" && !prefersReducedMotion()) {
      gsap.fromTo(
        dialog,
        { opacity: 0, scale: 0.98, y: 8 },
        {
          opacity: 1,
          scale: 1,
          y: 0,
          duration: 0.3,
          ease: "power2.out",
          clearProps: "transform,opacity",
        }
      );
    }
  }

  function setupDialogCloseOnBackdrop(dialog) {
    if (!dialog) return;
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) {
        dialog.close();
      }
    });
  }

  function initModals() {
    const installModal = document.getElementById("install-modal");
    const findingModal = document.getElementById("finding-modal");
    const mobileNavModal = document.getElementById("mobile-nav-modal");

    [installModal, findingModal, mobileNavModal].forEach(setupDialogCloseOnBackdrop);

    document.querySelectorAll("[data-open-modal]").forEach((trigger) => {
      trigger.addEventListener("click", () => {
        const parentDialog = trigger.closest("dialog");
        if (parentDialog && parentDialog.open) {
          parentDialog.close();
        }
        const targetId = trigger.getAttribute("data-open-modal");
        const modal = document.getElementById(targetId);
        if (!modal || typeof modal.showModal !== "function") return;
        modal.showModal();
        animateDialogOpen(modal);
      });
    });

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const modal = btn.closest("dialog");
        if (modal) modal.close();
      });
    });

    if (mobileNavModal) {
      mobileNavModal.querySelectorAll("a[href]").forEach((link) => {
        link.addEventListener("click", () => mobileNavModal.close());
      });
    }

    if (installModal) {
      const SNIPPETS = {
        cargo: {
          desc: "Installs the static vantage CLI binary from crates.io (requires Rust 1.88+).",
          code: "cargo install vantage-crypto",
          note: "Verify installation with vantage --version and run vantage scan . inside any repository.",
        },
        source: {
          desc: "Clone the repository and build the release binary locally.",
          code: "git clone https://github.com/damndeepesh/vantage && cd vantage && make build",
          note: "Outputs ./target/release/vantage. Run make check to execute synthetic accuracy and schema tests.",
        },
        action: {
          desc: "Pin to a release commit SHA in CI to upload SARIF and gate pull requests.",
          code: "- uses: damndeepesh/vantage@v0.1.0\n  with:\n    version: v0.1.0\n    baseline: vantage-baseline.json\n    fail-on: vulnerable",
          note: "Verifies release SHA-256 checksums and build provenance attestation before running.",
        },
        mcp: {
          desc: "Serve deterministic AST scans over stdio to Claude Code or any MCP client.",
          code: "claude mcp add vantage -- vantage mcp --root .",
          note: "Scans cannot leave --root. Live endpoint probing stays disabled unless --allow-file is provided.",
        },
      };

      const tabs = Array.from(installModal.querySelectorAll("[data-install-tab]"));
      const descEl = document.getElementById("install-modal-desc");
      const codeEl = document.getElementById("install-modal-code");
      const noteEl = document.getElementById("install-modal-note");
      const copyBtn = document.getElementById("install-modal-copy");

      function selectInstallMethod(key) {
        const item = SNIPPETS[key];
        if (!item) return;
        tabs.forEach((t) => {
          const active = t.getAttribute("data-install-tab") === key;
          t.setAttribute("aria-selected", String(active));
        });
        if (descEl) descEl.textContent = item.desc;
        if (codeEl) codeEl.textContent = item.code;
        if (noteEl) noteEl.textContent = item.note;
        if (copyBtn) copyBtn.setAttribute("data-copy", item.code);
      }

      tabs.forEach((tab) => {
        tab.addEventListener("click", () => {
          selectInstallMethod(tab.getAttribute("data-install-tab"));
        });
      });
    }

    if (findingModal) {
      const titleEl = document.getElementById("finding-modal-title");
      const statusEl = document.getElementById("finding-modal-status");
      const jsonEl = document.getElementById("finding-modal-json");
      const suppressEl = document.getElementById("finding-modal-suppress");
      const copySuppressBtn = document.getElementById("finding-modal-copy");

      document.querySelectorAll("[data-finding-json]").forEach((row) => {
        row.addEventListener("click", () => {
          const title = row.getAttribute("data-finding-title") || "Finding details";
          const statusText = row.getAttribute("data-finding-status") || "";
          const statusClass = row.getAttribute("data-finding-tone") || "status-tag--warn";
          const jsonText = row.getAttribute("data-finding-json") || "{}";
          const suppressText = row.getAttribute("data-finding-suppress") || "";

          if (titleEl) titleEl.textContent = title;
          if (statusEl) {
            statusEl.textContent = statusText;
            statusEl.className = `status-tag ${statusClass}`;
          }
          if (jsonEl) jsonEl.textContent = jsonText;
          if (suppressEl) suppressEl.textContent = suppressText;
          if (copySuppressBtn) copySuppressBtn.setAttribute("data-copy", suppressText);

          findingModal.showModal();
          animateDialogOpen(findingModal);
        });
      });
    }
  }

  /* Safe inline Markdown + MDX formatter (no raw innerHTML injection) */
  function appendFormattedInline(parent, text) {
    const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\(https:\/\/[^)\s]+\))/g;
    let lastIndex = 0;
    let match;
    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > lastIndex) {
        parent.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
      }
      const token = match[0];
      if (token.startsWith("[")) {
        const sep = token.indexOf("](");
        const a = document.createElement("a");
        a.textContent = token.slice(1, sep);
        a.href = token.slice(sep + 2, -1);
        a.rel = "noopener noreferrer";
        a.target = "_blank";
        parent.appendChild(a);
      } else if (token.startsWith("**")) {
        const strong = document.createElement("strong");
        appendFormattedInline(strong, token.slice(2, -2));
        parent.appendChild(strong);
      } else {
        const code = document.createElement("code");
        code.textContent = token.slice(1, -1);
        parent.appendChild(code);
      }
      lastIndex = tokenRe.lastIndex;
    }
    if (lastIndex < text.length) {
      parent.appendChild(document.createTextNode(text.slice(lastIndex)));
    }
  }

  function parseFrontmatterAndBody(raw) {
    const normalized = raw.replace(/\r\n/g, "\n");
    if (!normalized.startsWith("---\n")) {
      return { meta: {}, body: normalized };
    }
    const endIdx = normalized.indexOf("\n---\n", 4);
    if (endIdx === -1) {
      return { meta: {}, body: normalized };
    }
    const yamlBlock = normalized.slice(4, endIdx);
    const body = normalized.slice(endIdx + 5).trim();
    const meta = {};
    yamlBlock.split("\n").forEach((line) => {
      const colonIdx = line.indexOf(":");
      if (colonIdx === -1) return;
      const key = line.slice(0, colonIdx).trim();
      let val = line.slice(colonIdx + 1).trim();
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1);
      }
      meta[key] = val;
    });
    return { meta, body };
  }

  function renderMdxInto(container, body) {
    container.textContent = "";
    const lines = body.split("\n");
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      if (!trimmed) {
        i += 1;
        continue;
      }

      // Fenced code block
      if (trimmed.startsWith("```")) {
        const lang = trimmed.slice(3).trim() || "text";
        const codeLines = [];
        i += 1;
        while (i < lines.length && !lines[i].trim().startsWith("```")) {
          codeLines.push(lines[i]);
          i += 1;
        }
        i += 1;

        const codeText = codeLines.join("\n");
        const wrap = document.createElement("div");
        wrap.className = "mdx-code-wrap";

        const head = document.createElement("div");
        head.className = "mdx-code-head";
        const langLabel = document.createElement("span");
        langLabel.textContent = lang;
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "copy-btn copy-btn--dark";
        copyBtn.setAttribute("data-copy", codeText);
        copyBtn.setAttribute("data-copy-label", `${lang} snippet`);
        const btnText = document.createElement("span");
        btnText.setAttribute("data-copy-text", "");
        btnText.textContent = "Copy";
        copyBtn.appendChild(btnText);
        head.append(langLabel, copyBtn);

        const pre = document.createElement("pre");
        pre.className = "code-block";
        const codeEl = document.createElement("code");
        codeEl.textContent = codeText;
        pre.appendChild(codeEl);

        wrap.append(head, pre);
        container.appendChild(wrap);
        continue;
      }

      // MDX <AlgorithmExplorer />
      if (trimmed.startsWith("<AlgorithmExplorer")) {
        const ALGOS = [
          {
            id: "rsa2048",
            name: "RSA-2048",
            standard: "Classical · PKCS#1 / OAEP",
            exposure: "Vulnerable to Shor (2030/2035)",
            pk: 294,
            pkLabel: "294 B DER (256 B raw)",
            sig: 256,
            sigLabel: "256 B ciphertext / sig",
          },
          {
            id: "ecdsa256",
            name: "ECDSA P-256",
            standard: "Classical · secp256r1",
            exposure: "Vulnerable to Shor (2030/2035)",
            pk: 91,
            pkLabel: "91 B DER (65 B raw)",
            sig: 72,
            sigLabel: "70–72 B DER (64 B raw)",
          },
          {
            id: "ed25519",
            name: "Ed25519",
            standard: "Classical · RFC 8410",
            exposure: "Vulnerable to Shor (2030/2035)",
            pk: 44,
            pkLabel: "44 B DER (32 B raw)",
            sig: 64,
            sigLabel: "64 B exact signature",
          },
          {
            id: "mlkem768",
            name: "ML-KEM-768",
            standard: "NIST FIPS 203 · Category 3",
            exposure: "Quantum-Resistant",
            pk: 1184,
            pkLabel: "1,184 B public key",
            sig: 1088,
            sigLabel: "1,088 B ciphertext",
          },
          {
            id: "mldsa65",
            name: "ML-DSA-65",
            standard: "NIST FIPS 204 · Category 3",
            exposure: "Quantum-Resistant",
            pk: 1952,
            pkLabel: "1,952 B public key",
            sig: 3309,
            sigLabel: "3,309 B signature",
          },
          {
            id: "slhdsa128s",
            name: "SLH-DSA-128s",
            standard: "NIST FIPS 205 · Category 1",
            exposure: "Quantum-Resistant (hash-based)",
            pk: 32,
            pkLabel: "32 B public key",
            sig: 7856,
            sigLabel: "7,856 B signature",
          },
        ];

        const box = document.createElement("div");
        box.className = "algo-explorer";

        const tabRow = document.createElement("div");
        tabRow.className = "algo-explorer__tabs";
        tabRow.setAttribute("role", "group");
        tabRow.setAttribute("aria-label", "Select cryptographic algorithm");

        const metaRow = document.createElement("div");
        metaRow.className = "algo-explorer__meta";
        const stdSpan = document.createElement("span");
        const expSpan = document.createElement("span");
        metaRow.append(stdSpan, expSpan);

        const bars = document.createElement("div");
        bars.className = "algo-explorer__bars";

        function makeBarRow(label) {
          const row = document.createElement("div");
          row.className = "algo-bar-row";
          const top = document.createElement("div");
          top.className = "algo-bar-row__top";
          const lbl = document.createElement("span");
          lbl.textContent = label;
          const val = document.createElement("span");
          val.className = "tabular";
          top.append(lbl, val);
          const track = document.createElement("div");
          track.className = "algo-bar-track";
          const fill = document.createElement("div");
          fill.className = "algo-bar-fill";
          track.appendChild(fill);
          row.append(top, track);
          return { row, val, fill };
        }

        const pkBar = makeBarRow("Public key size");
        const sigBar = makeBarRow("Ciphertext / Signature size");
        bars.append(pkBar.row, sigBar.row);
        box.append(tabRow, metaRow, bars);

        function selectAlgo(algo) {
          Array.from(tabRow.children).forEach((b) =>
            b.setAttribute("aria-pressed", String(b.dataset.algo === algo.id))
          );
          stdSpan.textContent = algo.standard;
          expSpan.textContent = algo.exposure;
          pkBar.val.textContent = algo.pkLabel;
          sigBar.val.textContent = algo.sigLabel;

          const pkScale = Math.max(0.03, Math.min(1, algo.pk / 2000));
          const sigScale = Math.max(0.03, Math.min(1, algo.sig / 7856));
          if (typeof gsap !== "undefined") {
            const dur = prefersReducedMotion() ? 0 : 0.35;
            gsap.to(pkBar.fill, { scaleX: pkScale, duration: dur, ease: "power2.out" });
            gsap.to(sigBar.fill, { scaleX: sigScale, duration: dur, ease: "power2.out" });
          } else {
            pkBar.fill.style.transform = `scaleX(${pkScale})`;
            sigBar.fill.style.transform = `scaleX(${sigScale})`;
          }
        }

        ALGOS.forEach((algo, idx) => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "algo-explorer__tab";
          btn.dataset.algo = algo.id;
          btn.textContent = algo.name;
          btn.setAttribute("aria-pressed", String(idx === 3));
          btn.addEventListener("click", () => selectAlgo(algo));
          tabRow.appendChild(btn);
        });

        selectAlgo(ALGOS[3]); // default ML-KEM-768
        container.appendChild(box);
        i += 1;
        continue;
      }

      // MDX <MetricGrid items="..." />
      if (trimmed.startsWith("<MetricGrid")) {
        const m = trimmed.match(/items="([^"]+)"/);
        if (m) {
          const sep = m[1].includes(";") ? ";" : ",";
          const grid = document.createElement("div");
          grid.className = "mdx-metrics";
          m[1].split(sep).forEach((entry) => {
            const [val, label] = entry.split("|");
            const card = document.createElement("div");
            card.className = "mdx-metric";
            const valEl = document.createElement("span");
            valEl.className = "mdx-metric__val";
            valEl.textContent = (val || "").trim();
            const labelEl = document.createElement("span");
            labelEl.className = "mdx-metric__label";
            labelEl.textContent = (label || "").trim();
            card.append(valEl, labelEl);
            grid.appendChild(card);
          });
          container.appendChild(grid);
        }
        i += 1;
        continue;
      }

      // MDX <Callout type="..." title="..."> ... </Callout>
      if (trimmed.startsWith("<Callout")) {
        const typeMatch = trimmed.match(/type="([^"]+)"/);
        const titleMatch = trimmed.match(/title="([^"]+)"/);
        const calloutType = typeMatch ? typeMatch[1] : "note";
        const calloutTitle = titleMatch ? titleMatch[1] : "Note";
        const bodyLines = [];
        i += 1;
        while (i < lines.length && !lines[i].trim().startsWith("</Callout>")) {
          bodyLines.push(lines[i].trim());
          i += 1;
        }
        i += 1;

        const box = document.createElement("aside");
        box.className = calloutType === "warn" ? "mdx-callout mdx-callout--warn" : "mdx-callout";
        const titleEl = document.createElement("div");
        titleEl.className = "mdx-callout__title";
        titleEl.textContent = calloutTitle;
        const p = document.createElement("p");
        p.className = "mdx-callout__body";
        appendFormattedInline(p, bodyLines.join(" "));
        box.append(titleEl, p);
        container.appendChild(box);
        continue;
      }

      // Markdown table
      if (
        trimmed.startsWith("|") &&
        i + 1 < lines.length &&
        /^\|[\s:|-]+\|?$/.test(lines[i + 1].trim())
      ) {
        const parseRow = (rowStr) =>
          rowStr
            .trim()
            .replace(/^\|/, "")
            .replace(/\|$/, "")
            .split("|")
            .map((cell) => cell.trim());

        const headers = parseRow(trimmed);
        i += 2; // skip header & separator
        const rows = [];
        while (i < lines.length && lines[i].trim().startsWith("|")) {
          rows.push(parseRow(lines[i]));
          i += 1;
        }

        const wrap = document.createElement("div");
        wrap.className = "table-wrap";
        const table = document.createElement("table");
        table.className = "bench-table";

        const thead = document.createElement("thead");
        const headTr = document.createElement("tr");
        headers.forEach((h) => {
          const th = document.createElement("th");
          th.scope = "col";
          appendFormattedInline(th, h);
          headTr.appendChild(th);
        });
        thead.appendChild(headTr);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        rows.forEach((cells) => {
          const tr = document.createElement("tr");
          cells.forEach((c, idx) => {
            const td = document.createElement("td");
            if (idx === 0) td.className = "bench-source";
            appendFormattedInline(td, c);
            tr.appendChild(td);
          });
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        container.appendChild(wrap);
        continue;
      }

      // Headings
      if (trimmed.startsWith("## ")) {
        const h2 = document.createElement("h2");
        appendFormattedInline(h2, trimmed.slice(3));
        container.appendChild(h2);
        i += 1;
        continue;
      }

      if (trimmed.startsWith("### ")) {
        const h3 = document.createElement("h3");
        appendFormattedInline(h3, trimmed.slice(4));
        container.appendChild(h3);
        i += 1;
        continue;
      }

      // Unordered list
      if (trimmed.startsWith("- ")) {
        const ul = document.createElement("ul");
        while (i < lines.length && lines[i].trim().startsWith("- ")) {
          const li = document.createElement("li");
          let text = lines[i].trim().slice(2);
          i += 1;
          // hard-wrapped continuation lines are indented under the item
          while (i < lines.length && /^\s+\S/.test(lines[i]) && !lines[i].trim().startsWith("- ")) {
            text += ` ${lines[i].trim()}`;
            i += 1;
          }
          appendFormattedInline(li, text);
          ul.appendChild(li);
        }
        container.appendChild(ul);
        continue;
      }

      // Ordered list
      if (/^\d+\.\s/.test(trimmed)) {
        const ol = document.createElement("ol");
        while (i < lines.length && /^\d+\.\s/.test(lines[i].trim())) {
          const li = document.createElement("li");
          let text = lines[i].trim().replace(/^\d+\.\s+/, "");
          i += 1;
          while (i < lines.length && /^\s+\S/.test(lines[i]) && !/^\s*\d+\.\s/.test(lines[i])) {
            text += ` ${lines[i].trim()}`;
            i += 1;
          }
          appendFormattedInline(li, text);
          ol.appendChild(li);
        }
        container.appendChild(ol);
        continue;
      }

      // Paragraph
      const paraLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !lines[i].trim().startsWith("## ") &&
        !lines[i].trim().startsWith("### ") &&
        !lines[i].trim().startsWith("```") &&
        !lines[i].trim().startsWith("|") &&
        !lines[i].trim().startsWith("- ") &&
        !/^\d+\.\s/.test(lines[i].trim()) &&
        !lines[i].trim().startsWith("<Callout") &&
        !lines[i].trim().startsWith("<MetricGrid")
      ) {
        paraLines.push(lines[i].trim());
        i += 1;
      }
      const p = document.createElement("p");
      appendFormattedInline(p, paraLines.join(" "));
      container.appendChild(p);
    }
  }

  const DOC_SLUGS = ["architecture", "security", "changelog", "coverage-gaps"];
  const mdxCache = new Map();

  async function loadMdx(slug, dir = "blog", ext = "mdx") {
    const key = `${dir}/${slug}`;
    if (mdxCache.has(key)) return mdxCache.get(key);
    const res = await fetch(`./content/${dir}/${slug}.${ext}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const raw = await res.text();
    mdxCache.set(key, raw);
    return raw;
  }

  function initBlog() {
    const blogGrid = document.getElementById("blog-grid");
    const filterButtons = Array.from(document.querySelectorAll("[data-blog-filter]"));
    const countLabel = document.getElementById("blog-count");
    const searchInput = document.getElementById("blog-search");
    const emptyState = document.getElementById("blog-empty");
    const cards = blogGrid ? Array.from(blogGrid.querySelectorAll(".blog-card")) : [];
    let filter = "all";
    let query = "";

    function applyFilters() {
      const canFlip =
        typeof gsap !== "undefined" && typeof Flip !== "undefined" && !prefersReducedMotion();
      const state = canFlip ? Flip.getState(cards) : null;
      let visibleCount = 0;
      cards.forEach((card) => {
        const catMatch = filter === "all" || card.getAttribute("data-category") === filter;
        const textMatch = !query || card.textContent.toLowerCase().includes(query);
        const match = catMatch && textMatch;
        card.hidden = !match;
        if (match) visibleCount += 1;
      });
      if (countLabel) {
        countLabel.textContent = `${visibleCount} ${visibleCount === 1 ? "article" : "articles"}`;
      }
      if (emptyState) emptyState.hidden = visibleCount > 0;
      if (state) {
        Flip.from(state, {
          duration: 0.35,
          ease: "power2.out",
          scale: true,
          absolute: true,
          onEnter: (els) =>
            gsap.fromTo(
              els,
              { opacity: 0, scale: 0.96 },
              { opacity: 1, scale: 1, duration: 0.25, clearProps: "transform,opacity" }
            ),
          onLeave: (els) => gsap.to(els, { opacity: 0, scale: 0.96, duration: 0.15 }),
          onComplete: () => {
            if (typeof ScrollTrigger !== "undefined") ScrollTrigger.refresh();
          },
        });
      } else if (typeof ScrollTrigger !== "undefined") {
        ScrollTrigger.refresh();
      }
    }

    filterButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        filter = btn.getAttribute("data-blog-filter") || "all";
        filterButtons.forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
        applyFilters();
      });
    });

    if (searchInput) {
      searchInput.addEventListener("input", () => {
        query = searchInput.value.trim().toLowerCase();
        applyFilters();
      });
    }
  }

  async function initArticlePage() {
    const root = document.getElementById("article-root");
    if (!root) return;

    const params = new URLSearchParams(window.location.search);
    const docRequested = params.get("doc") || "";
    const isDoc = DOC_SLUGS.includes(docRequested);
    const requested = params.get("post") || "";
    const slug = isDoc
      ? docRequested
      : BLOG_SLUGS.includes(requested)
        ? requested
        : BLOG_SLUGS[0];
    const idx = isDoc ? -1 : BLOG_SLUGS.indexOf(slug);

    const catEl = document.getElementById("article-cat");
    const titleEl = document.getElementById("article-title");
    const summaryEl = document.getElementById("article-summary");
    const metaEl = document.getElementById("article-meta");
    const bodyEl = document.getElementById("article-body");
    const shareBtn = document.getElementById("article-share-btn");
    const prevLink = document.getElementById("article-prev");
    const prevTitle = document.getElementById("article-prev-title");
    const nextLink = document.getElementById("article-next");
    const nextTitle = document.getElementById("article-next-title");

    if (shareBtn) {
      shareBtn.setAttribute("data-copy", window.location.href);
    }

    try {
      const raw = isDoc ? await loadMdx(slug, "docs", "md") : await loadMdx(slug);
      const { meta, body } = parseFrontmatterAndBody(raw);

      if (meta.title) {
        document.title = `${meta.title} | Vantage ${isDoc ? "Docs" : "Insights"}`;
      }
      if (isDoc) {
        document.querySelectorAll('.nav-link[aria-current="page"]').forEach((a) => a.removeAttribute("aria-current"));
        const back = document.querySelector(".article-back");
        if (back) {
          back.href = "./usage.html";
          back.querySelector("span:last-child").textContent = "Usage reference";
        }
        if (shareBtn) shareBtn.querySelector("[data-copy-text]").textContent = "Share page";
      }
      if (catEl) catEl.textContent = meta.category || "Engineering";
      if (titleEl) titleEl.textContent = meta.title || slug;
      if (summaryEl) summaryEl.textContent = meta.summary || "";
      if (metaEl) {
        metaEl.textContent = isDoc
          ? meta.source || ""
          : [meta.date, meta.readTime, meta.sourceRef].filter(Boolean).join(" · ");
      }
      if (bodyEl) renderMdxInto(bodyEl, body);
      if (typeof ScrollTrigger !== "undefined") ScrollTrigger.refresh();
    } catch {
      if (titleEl) titleEl.textContent = "Article unavailable";
      if (bodyEl) {
        bodyEl.textContent =
          "Open this page over HTTP (for example python3 -m http.server 4173 --directory site) to view articles.";
      }
    }

    if (idx > 0 && prevLink && prevTitle) {
      const prevSlug = BLOG_SLUGS[idx - 1];
      prevLink.href = `./article.html?post=${prevSlug}`;
      prevLink.hidden = false;
      loadMdx(prevSlug)
        .then((raw) => {
          const { meta } = parseFrontmatterAndBody(raw);
          prevTitle.textContent = meta.title || prevSlug;
        })
        .catch(() => {
          prevTitle.textContent = prevSlug;
        });
    }

    if (idx >= 0 && idx < BLOG_SLUGS.length - 1 && nextLink && nextTitle) {
      const nextSlug = BLOG_SLUGS[idx + 1];
      nextLink.href = `./article.html?post=${nextSlug}`;
      nextLink.hidden = false;
      loadMdx(nextSlug)
        .then((raw) => {
          const { meta } = parseFrontmatterAndBody(raw);
          nextTitle.textContent = meta.title || nextSlug;
        })
        .catch(() => {
          nextTitle.textContent = nextSlug;
        });
    }
  }

  function initSmoothScrollLinks() {
    if (typeof gsap === "undefined" || typeof ScrollToPlugin === "undefined") return;

    document.querySelectorAll('a[href^="#"]').forEach((anchor) => {
      anchor.addEventListener("click", (event) => {
        const href = anchor.getAttribute("href");
        if (!href || href === "#") return;
        const target = document.querySelector(href);
        if (!target) return;

        event.preventDefault();
        const offsetY = href === "#top" ? 0 : 88;
        gsap.to(window, {
          duration: prefersReducedMotion() ? 0 : 0.72,
          scrollTo: { y: target, offsetY },
          ease: "power3.inOut",
          overwrite: "auto",
        });

        if (window.history && window.history.replaceState) {
          window.history.replaceState(null, "", href);
        }
      });
    });
  }

  function initMotion() {
    if (typeof gsap === "undefined") return;

    const plugins = [];
    if (typeof ScrollTrigger !== "undefined") plugins.push(ScrollTrigger);
    if (typeof ScrollToPlugin !== "undefined") plugins.push(ScrollToPlugin);
    if (typeof Flip !== "undefined") plugins.push(Flip);
    if (plugins.length > 0) gsap.registerPlugin(...plugins);

    const mm = gsap.matchMedia();

    mm.add(
      {
        isDesktop: "(min-width: 62rem)",
        reduceMotion: "(prefers-reduced-motion: reduce)",
      },
      (context) => {
        const { isDesktop, reduceMotion } = context.conditions;

        // Global scroll progress hairline using gsap.utils.pipe + clamp
        const globalProgress = document.querySelector(".scroll-progress");
        if (globalProgress && typeof ScrollTrigger !== "undefined") {
          const clampProgress = gsap.utils.pipe(gsap.utils.clamp(0, 1));
          ScrollTrigger.create({
            trigger: document.documentElement,
            start: "top top",
            end: "bottom bottom",
            onUpdate: (self) => {
              gsap.set(globalProgress, { scaleX: clampProgress(self.progress) });
            },
          });
        }

        if (reduceMotion) {
          gsap.set("[data-hero-stagger], .workbench-bezel, [data-reveal]", {
            clearProps: "all",
          });
          return;
        }

        const heroTl = gsap.timeline({
          defaults: { duration: 0.52, ease: "power3.out" },
        });

        heroTl.from("[data-hero-stagger]", {
          y: 14,
          autoAlpha: 0,
          stagger: 0.08,
          clearProps: "transform,opacity,visibility",
        });

        if (document.querySelector(".workbench-bezel")) {
          heroTl.from(
            ".workbench-bezel",
            {
              y: 18,
              scale: 0.985,
              autoAlpha: 0,
              duration: 0.58,
              clearProps: "transform,opacity,visibility",
            },
            "-=0.34"
          );
        }

        if (typeof ScrollTrigger !== "undefined") {
          if (isDesktop) {
            if (document.querySelector(".hero-lattice")) {
              gsap.to(".hero-lattice", {
                y: 56,
                rotation: 8,
                ease: "none",
                scrollTrigger: {
                  trigger: ".hero",
                  start: "top top",
                  end: "bottom top",
                  scrub: 0.8,
                },
              });
            }

            if (document.querySelector(".bg-canvas__halo")) {
              gsap.to(".bg-canvas__halo", {
                y: 64,
                ease: "none",
                scrollTrigger: {
                  trigger: "body",
                  start: "top top",
                  end: "bottom bottom",
                  scrub: 0.8,
                },
              });
            }
          }

          const allReveals = gsap.utils.toArray("[data-reveal]");
          const belowFold = allReveals.filter(
            (el) => el.getBoundingClientRect().top > window.innerHeight * 0.92
          );

          if (belowFold.length > 0) {
            gsap.set(belowFold, { y: 18, autoAlpha: 0 });

            ScrollTrigger.batch(belowFold, {
              interval: 0.08,
              batchMax: 4,
              start: "top 88%",
              once: true,
              onEnter: (batch) => {
                gsap.to(batch, {
                  y: 0,
                  autoAlpha: 1,
                  duration: 0.48,
                  ease: "power3.out",
                  stagger: 0.08,
                  clearProps: "transform,opacity,visibility",
                  overwrite: true,
                });
              },
            });
          }

          ScrollTrigger.refresh();
        }
      }
    );
  }

  function initDocsPage() {
    const builder = document.getElementById("cli-builder");
    if (builder) {
      const state = { format: "json", fail: "none", baseline: "off" };
      const cmdEl = document.getElementById("cli-builder-cmd");
      const copyBtn = document.getElementById("cli-builder-copy");

      function updateBuilder() {
        const parts = ["vantage scan ."];
        if (state.baseline === "on") parts.push("--baseline vantage-baseline.json");
        if (state.fail !== "none") parts.push(`--fail-on ${state.fail}`);
        if (state.format === "sarif") parts.push("--format sarif > vantage.sarif");
        else if (state.format === "cbom") parts.push("--format cbom > cbom.json");
        const cmd = parts.join(" ");
        if (cmdEl) cmdEl.textContent = `$ ${cmd}`;
        if (copyBtn) copyBtn.setAttribute("data-copy", cmd);
      }

      builder.querySelectorAll("[data-cli-opt]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const opt = btn.getAttribute("data-cli-opt");
          const val = btn.getAttribute("data-cli-val");
          if (!opt || !val) return;
          state[opt] = val;
          builder.querySelectorAll(`[data-cli-opt="${opt}"]`).forEach((b) =>
            b.setAttribute("aria-pressed", String(b === btn))
          );
          updateBuilder();
        });
      });

      updateBuilder();
    }

    const toc = document.getElementById("docs-toc");
    if (toc && typeof ScrollTrigger !== "undefined") {
      gsap.registerPlugin(ScrollTrigger);
      const links = Array.from(toc.querySelectorAll("a[href^='#']"));
      function setActive(id) {
        links.forEach((a) => {
          if (a.getAttribute("href") === `#${id}`) {
            a.setAttribute("aria-current", "true");
          } else {
            a.removeAttribute("aria-current");
          }
        });
      }

      document.querySelectorAll(".docs-section[id]").forEach((sec) => {
        ScrollTrigger.create({
          trigger: sec,
          start: "top 35%",
          end: "bottom 35%",
          onEnter: () => setActive(sec.id),
          onEnterBack: () => setActive(sec.id),
        });
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    initHaptics();
    initSoundToggle();
    initCopyButtons();
    initWorkbenchTabs();
    initModals();
    initBlog();
    initArticlePage();
    initMotion();
    initDocsPage();
    initSmoothScrollLinks();
  });
})();
