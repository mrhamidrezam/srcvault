(function () {
  "use strict";

  // Mobile sidebar toggle
  const menuBtn = document.getElementById("menuBtn");
  const sidebar = document.getElementById("sidebar");
  if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", () => {
      sidebar.classList.toggle("open");
    });
    sidebar.querySelectorAll(".nav-link").forEach((link) => {
      link.addEventListener("click", () => sidebar.classList.remove("open"));
    });
  }

  // Copy buttons
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy");
      const codeEl = targetId ? document.getElementById(targetId) : null;
      if (!codeEl) return;
      const text = codeEl.textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = "Copied";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = orig;
          btn.classList.remove("copied");
        }, 1600);
      } catch {
        btn.textContent = "Select";
      }
    });
  });

  // Sidebar live search filter
  const searchBox = document.getElementById("navSearch");
  const navItems = Array.from(document.querySelectorAll(".nav-item"));
  if (searchBox) {
    searchBox.addEventListener("input", () => {
      const q = searchBox.value.trim().toLowerCase();
      navItems.forEach((item) => {
        const txt = (item.textContent || "").toLowerCase();
        item.classList.toggle("hidden", q.length > 0 && !txt.includes(q));
      });
    });
  }

  // Scrollspy active link highlighting
  const sections = Array.from(document.querySelectorAll(".doc-section"));
  const navLinks = Array.from(document.querySelectorAll(".nav-link"));
  if (sections.length && "IntersectionObserver" in window) {
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (!visible.length) return;
        const id = visible[0].target.id;
        navLinks.forEach((lnk) => {
          lnk.classList.toggle("active", lnk.getAttribute("href") === `#${id}`);
        });
      },
      { rootMargin: "-70px 0px -60% 0px", threshold: 0.05 }
    );
    sections.forEach((sec) => observer.observe(sec));
  }

  // Interactive Command & srcvault.toml Builder
  const elPath = document.getElementById("bPath");
  const elOut = document.getElementById("bOut");
  const elFmt = document.getElementById("bFmt");
  const elLevel = document.getElementById("bLevel");
  const elDb = document.getElementById("bDb");
  const elIgnore = document.getElementById("bIgnore");
  const elKeep = document.getElementById("bKeep");
  const elSqlite = document.getElementById("bSqlite");
  const elRepro = document.getElementById("bRepro");
  const elSecrets = document.getElementById("bSecrets");
  const elDryRun = document.getElementById("bDryRun");
  const outCli = document.getElementById("builderCliOutput");
  const outToml = document.getElementById("builderTomlOutput");

  function updateBuilder() {
    if (!outCli || !outToml) return;

    const projPath = (elPath?.value || ".").trim() || ".";
    const outDest = (elOut?.value || "").trim();
    const fmt = elFmt?.value || "zip";
    const level = Math.min(9, Math.max(0, Number(elLevel?.value || 6)));
    const dbUri = (elDb?.value || "").trim();
    const extraIgnores = (elIgnore?.value || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const keep = Math.max(0, Number(elKeep?.value || 7));
    const withSqlite = Boolean(elSqlite?.checked);
    const repro = Boolean(elRepro?.checked);
    const includeSecrets = Boolean(elSecrets?.checked);
    const dryRun = Boolean(elDryRun?.checked);

    const parts = ["srcvault backup", projPath];
    if (outDest) parts.push(`-o "${outDest}"`);
    parts.push(`--format ${fmt}`);
    if (level !== 6) parts.push(`--level ${level}`);
    if (withSqlite) parts.push("--with-sqlite");
    if (dbUri) parts.push(`--db "${dbUri}"`);
    extraIgnores.forEach((p) => parts.push(`--ignore "${p}"`));
    if (repro) parts.push("--reproducible");
    if (includeSecrets) parts.push("--include-secrets");
    if (dryRun) parts.push("--dry-run");

    outCli.textContent = parts.join(" \\\n  ");

    const tomlLines = [
      "[backup]",
      `format = "${fmt}"`,
      `compression_level = ${level}`,
      `reproducible = ${repro}`,
    ];
    if (outDest) tomlLines.push(`output = "${outDest}"`);
    tomlLines.push(
      "",
      "[ignore]",
      "default_bloat = true",
      "respect_gitignore = true",
      `exclude_secrets = ${!includeSecrets}`,
      `exclude = [${extraIgnores.map((p) => `"${p}"`).join(", ")}]`,
      "",
      "[databases]",
      `include_sqlite = ${withSqlite}`,
      `uris = [${dbUri ? `"${dbUri}"` : ""}]`,
      "",
      "[retention]",
      `keep = ${keep}`
    );
    outToml.textContent = tomlLines.join("\n");
  }

  [elPath, elOut, elFmt, elLevel, elDb, elIgnore, elKeep, elSqlite, elRepro, elSecrets, elDryRun]
    .filter(Boolean)
    .forEach((el) => el.addEventListener("input", updateBuilder));
  updateBuilder();
})();
