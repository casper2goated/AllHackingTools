const tabs = document.querySelectorAll(".tab");
const panels = {
  research: document.getElementById("panel-research"),
  image: document.getElementById("panel-image"),
};

tabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    tabs.forEach((item) => item.classList.toggle("is-active", item === tab));
    Object.entries(panels).forEach(([name, panel]) => {
      panel.hidden = name !== tab.dataset.tab;
    });
  });
});

function setStatus(id, message, isError) {
  const node = document.getElementById(id);
  node.hidden = !message;
  node.textContent = message || "";
  node.classList.toggle("is-error", Boolean(isError));
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

function link(href, text) {
  const node = document.createElement("a");
  node.href = href;
  node.target = "_blank";
  node.rel = "noopener noreferrer";
  node.textContent = text;
  return node;
}

function renderResearch(target, data) {
  target.replaceChildren();
  target.hidden = false;
  target.append(el("h2", "", "Briefing"));
  target.append(el("p", "brief", data.briefing || ""));

  if (data.steps && data.steps.length) {
    target.append(el("h3", "", "Agent steps"));
    const list = document.createElement("ol");
    list.className = "steps";
    data.steps.forEach((step) => list.append(el("li", "", step)));
    target.append(list);
  }

  if (data.followups && data.followups.length) {
    target.append(el("h3", "", "Follow-up searches"));
    const row = el("div", "followups");
    data.followups.forEach((item) => {
      const chip = el("button", "chip", item);
      chip.type = "button";
      chip.addEventListener("click", () => {
        document.getElementById("query").value = item;
        document.getElementById("research-form").requestSubmit();
      });
      row.append(chip);
    });
    target.append(row);
  }

  target.append(el("h3", "", "Sources"));
  (data.sources || []).forEach((source, index) => {
    const block = el("div", "source");
    let host = "";
    try { host = new URL(source.url).hostname.replace(/^www\./, ""); } catch (error) { host = ""; }
    block.append(el("strong", "", "[" + (index + 1) + "] " + source.title));
    if (host) block.append(el("span", "meta", " · " + host));
    block.append(document.createElement("br"));
    block.append(link(source.url, source.url));
    if (source.snippet) block.append(el("p", "meta", source.snippet));
    target.append(block);
  });
}

function renderImage(target, data) {
  target.replaceChildren();
  target.hidden = false;
  target.append(el("h2", "", "Image lookup"));
  target.append(el("p", "meta", data.note || ""));

  if (data.tags && data.tags.length) {
    target.append(el("h3", "", "What the picture shows"));
    const row = el("div", "chips");
    data.tags.forEach((tag) => row.append(el("span", "chip", tag)));
    target.append(row);
  }

  target.append(el("h3", "", "Pages with this image"));
  if (!data.sites || !data.sites.length) {
    target.append(el("p", "meta", "No matching pages were returned."));
  } else {
    data.sites.forEach((site) => {
      const block = el("div", "site");
      block.append(link(site.url, site.title));
      target.append(block);
    });
  }

  target.append(el("h3", "", "Similar images"));
  if (!data.similar || !data.similar.length) {
    target.append(el("p", "meta", "No similar images were returned."));
  } else {
    const grid = el("div", "grid");
    data.similar.forEach((shot) => {
      const card = el("div", "shot");
      if (shot.thumb && /^https?:\/\//.test(shot.thumb)) {
        const img = document.createElement("img");
        img.src = shot.thumb;
        img.alt = shot.title || "Similar image";
        img.addEventListener("error", () => img.remove());
        card.append(img);
      }
      card.append(link(shot.url, shot.title || shot.url));
      grid.append(card);
    });
    target.append(grid);
  }

  if (data.related && data.related.briefing) {
    target.append(el("h3", "", "Related public-web briefing"));
    target.append(el("p", "brief", data.related.briefing));
  }
}

document.getElementById("research-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const query = document.getElementById("query").value.trim();
  const result = document.getElementById("research-result");
  result.hidden = true;
  setStatus("research-status", "The research agent is searching…");
  try {
    const response = await fetch("/api/research", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Search failed.");
    setStatus("research-status", data.sources.length + " sources");
    renderResearch(result, data);
  } catch (error) {
    setStatus("research-status", error.message, true);
  }
});

document.getElementById("image-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = document.getElementById("image").files[0];
  const result = document.getElementById("image-result");
  result.hidden = true;
  if (!file) {
    setStatus("image-status", "Choose an image file.", true);
    return;
  }
  setStatus("image-status", "Looking up this picture…");
  const body = new FormData();
  body.append("image", file);
  try {
    const response = await fetch("/api/image", { method: "POST", body });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Image lookup failed.");
    setStatus("image-status", (data.sites || []).length + " matching pages");
    renderImage(result, data);
  } catch (error) {
    setStatus("image-status", error.message, true);
  }
});
