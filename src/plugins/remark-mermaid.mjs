function escapeHtml(value) {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function transformNode(node) {
  if (!node || !Array.isArray(node.children)) return;
  for (let i = 0; i < node.children.length; i += 1) {
    const child = node.children[i];
    if (child && child.type === "code" && child.lang === "mermaid") {
      node.children[i] = {
        type: "html",
        value: `<div class="mermaid-diagram" data-pagefind-ignore><div class="mermaid-toolbar"><button type="button" class="mermaid-expand-btn" aria-label="Expand diagram" title="Expand diagram"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/></svg><span>Expand</span></button></div><pre class="mermaid-source" hidden>${escapeHtml(child.value)}</pre><div class="mermaid-render"></div></div>`,
      };
    } else {
      transformNode(child);
    }
  }
}

export default function remarkMermaid() {
  return (tree) => {
    transformNode(tree);
  };
}
