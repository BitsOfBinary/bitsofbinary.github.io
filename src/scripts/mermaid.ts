const FONT_FAMILY = '"IBM Plex Sans", ui-sans-serif, system-ui, sans-serif';

const DARK_THEME_VARS = {
  background: "#1d1c1a",
  mainBkg: "#252421",
  primaryColor: "#252421",
  primaryTextColor: "#e7e5e0",
  primaryBorderColor: "#3f3c37",
  secondaryColor: "#1d1c1a",
  secondaryTextColor: "#e7e5e0",
  secondaryBorderColor: "#3f3c37",
  tertiaryColor: "#151514",
  tertiaryTextColor: "#e7e5e0",
  tertiaryBorderColor: "#3f3c37",
  lineColor: "#a6a196",
  textColor: "#e7e5e0",
  clusterBkg: "#151514",
  clusterBorder: "#3f3c37",
  titleColor: "#e7e5e0",
  edgeLabelBackground: "#1d1c1a",
  nodeTextColor: "#e7e5e0",
  actorBkg: "#252421",
  actorBorder: "#3f3c37",
  actorTextColor: "#e7e5e0",
  actorLineColor: "#3f3c37",
  signalColor: "#a6a196",
  signalTextColor: "#e7e5e0",
  labelBoxBkgColor: "#252421",
  labelBoxBorderColor: "#d98a3c",
  labelTextColor: "#e7e5e0",
  loopTextColor: "#d98a3c",
  noteBkgColor: "#252421",
  noteTextColor: "#e7e5e0",
  noteBorderColor: "#3f3c37",
  activationBkgColor: "#252421",
  activationBorderColor: "#d98a3c",
  fontFamily: FONT_FAMILY,
  fontSize: "14px",
};

const LIGHT_THEME_VARS = {
  background: "#f2efe9",
  mainBkg: "#eae6de",
  primaryColor: "#eae6de",
  primaryTextColor: "#1c1b19",
  primaryBorderColor: "#c8c1b4",
  secondaryColor: "#f2efe9",
  secondaryTextColor: "#1c1b19",
  secondaryBorderColor: "#c8c1b4",
  tertiaryColor: "#faf9f6",
  tertiaryTextColor: "#1c1b19",
  tertiaryBorderColor: "#c8c1b4",
  lineColor: "#524f49",
  textColor: "#1c1b19",
  clusterBkg: "#faf9f6",
  clusterBorder: "#c8c1b4",
  titleColor: "#1c1b19",
  edgeLabelBackground: "#f2efe9",
  nodeTextColor: "#1c1b19",
  actorBkg: "#eae6de",
  actorBorder: "#c8c1b4",
  actorTextColor: "#1c1b19",
  actorLineColor: "#c8c1b4",
  signalColor: "#524f49",
  signalTextColor: "#1c1b19",
  labelBoxBkgColor: "#eae6de",
  labelBoxBorderColor: "#b45309",
  labelTextColor: "#1c1b19",
  loopTextColor: "#b45309",
  noteBkgColor: "#eae6de",
  noteTextColor: "#1c1b19",
  noteBorderColor: "#c8c1b4",
  activationBkgColor: "#eae6de",
  activationBorderColor: "#b45309",
  fontFamily: FONT_FAMILY,
  fontSize: "14px",
};

let renderPass = 0;
let observerAttached = false;

function getOrCreateLightbox(): { dialog: HTMLDialogElement; body: HTMLElement } {
  let dialog = document.getElementById("mermaid-lightbox") as HTMLDialogElement | null;
  if (!dialog) {
    dialog = document.createElement("dialog");
    dialog.id = "mermaid-lightbox";
    dialog.className = "mermaid-lightbox";
    dialog.setAttribute("data-pagefind-ignore", "");
    dialog.innerHTML = `
      <div class="mermaid-lightbox-header">
        <span class="font-mono text-xs text-[var(--text-muted)]">Diagram</span>
        <button type="button" class="mermaid-lightbox-close font-mono text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)]">Esc</button>
      </div>
      <div class="mermaid-lightbox-body"></div>
    `;
    document.body.appendChild(dialog);

    const closeBtn = dialog.querySelector<HTMLButtonElement>(".mermaid-lightbox-close");
    closeBtn?.addEventListener("click", () => dialog?.close());
    dialog.addEventListener("click", (e) => {
      if (e.target === dialog) dialog?.close();
    });
  }

  const body = dialog.querySelector<HTMLElement>(".mermaid-lightbox-body")!;
  return { dialog, body };
}

function openLightboxFrom(container: HTMLElement) {
  const renderedSvg = container.querySelector<SVGSVGElement>(".mermaid-render svg");
  if (!renderedSvg) return;

  const { dialog, body } = getOrCreateLightbox();
  const clone = renderedSvg.cloneNode(true) as SVGSVGElement;
  clone.style.width = "100%";
  clone.style.height = "auto";
  clone.style.maxWidth = "none";
  body.innerHTML = "";
  body.appendChild(clone);

  if (!dialog.open) {
    dialog.showModal();
  }
}

export async function initMermaidDiagrams() {
  const containers = Array.from(document.querySelectorAll<HTMLElement>(".mermaid-diagram"));
  if (containers.length === 0) return;

  const { default: mermaid } = await import("mermaid");

  const renderAll = async () => {
    const isDark = document.documentElement.classList.contains("dark");
    const themeVariables = isDark ? DARK_THEME_VARS : LIGHT_THEME_VARS;
    renderPass += 1;
    const pass = renderPass;

    mermaid.initialize({
      startOnLoad: false,
      securityLevel: "strict",
      theme: "base",
      themeVariables,
      flowchart: { htmlLabels: true, useMaxWidth: true },
      sequence: {
        useMaxWidth: true,
        wrap: true,
        width: 140,
        actorMargin: 24,
        boxMargin: 6,
        messageMargin: 34,
        actorFontSize: 13,
        messageFontSize: 13,
        noteFontSize: 13,
        actorFontFamily: FONT_FAMILY,
        messageFontFamily: FONT_FAMILY,
        noteFontFamily: FONT_FAMILY,
      },
    });

    for (let index = 0; index < containers.length; index += 1) {
      const container = containers[index];
      const sourceEl = container.querySelector<HTMLElement>(".mermaid-source");
      const targetEl = container.querySelector<HTMLElement>(".mermaid-render");
      if (!sourceEl || !targetEl) continue;

      const source = sourceEl.textContent?.trim() ?? "";
      if (!source) continue;

      const { svg } = await mermaid.render(`mermaid-${index}-${pass}`, source);
      targetEl.innerHTML = svg;

      if (!container.dataset.lightboxBound) {
        container.dataset.lightboxBound = "true";
        const expandBtn = container.querySelector<HTMLButtonElement>(".mermaid-expand-btn");
        expandBtn?.addEventListener("click", () => openLightboxFrom(container));
        targetEl.addEventListener("click", () => openLightboxFrom(container));
      }
    }
  };

  await renderAll();

  if (!observerAttached) {
    observerAttached = true;
    let lastIsDark = document.documentElement.classList.contains("dark");
    const observer = new MutationObserver(() => {
      const currentIsDark = document.documentElement.classList.contains("dark");
      if (currentIsDark !== lastIsDark) {
        lastIsDark = currentIsDark;
        void renderAll();
      }
    });
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class"],
    });
  }
}
