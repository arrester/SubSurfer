"use strict";

const element = (id) => document.getElementById(id);
const number = new Intl.NumberFormat();
const byName = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const svgNamespace = "http://www.w3.org/2000/svg";
const logoFor = new Map([
    ["apache", "apache"],
    ["apache http server", "apache"],
    ["bootstrap", "bootstrap"],
    ["cloudflare", "cloudflare"],
    ["express", "express"],
    ["github", "github"],
    ["github pages", "github"],
    ["jquery", "jquery"],
    ["next.js", "nextdotjs"],
    ["nginx", "nginx"],
    ["node.js", "nodedotjs"],
    ["nodejs", "nodedotjs"],
    ["php", "php"],
    ["python", "python"],
    ["react", "react"],
    ["wordpress", "wordpress"],
]);
const stageState = {
    pending: ["Pending", ""],
    running: ["Running", "•"],
    complete: ["Complete", "✓"],
    failed: ["Failed", "!"],
};
const scanState = {
    running: "Scan running",
    complete: "Scan complete",
    failed: "Scan failed",
};

const themeToggle = element("theme-toggle");
themeToggle.addEventListener("click", () => {
    const dark = themeToggle.getAttribute("aria-pressed") !== "true";
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    themeToggle.setAttribute("aria-pressed", String(dark));
});

function create(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
        node.className = className;
    }
    if (text !== undefined) {
        node.textContent = text;
    }
    return node;
}

function setScanStatus(status, text) {
    const node = element("scan-status");
    node.dataset.status = status;
    if (node.textContent !== text) {
        node.textContent = text;
    }
}

function renderPipeline(stages) {
    const complete = stages.filter((stage) => stage.status === "complete").length;
    const progress = element("progress-bar");
    progress.max = stages.length;
    progress.value = complete;
    element("pipeline-progress").textContent = `${complete} of ${stages.length} complete`;

    const stagesList = stages.map((stage) => {
        const item = create("li", "stage");
        item.dataset.status = stage.status;
        const [description, symbol] = stageState[stage.status];
        const marker = create("span", "stage-marker", symbol);
        marker.setAttribute("aria-hidden", "true");
        const text = create("span");
        text.append(
            create("span", "stage-label", stage.label),
            create("span", "stage-state", description)
        );
        item.append(marker, text);
        return item;
    });
    element("stage-list").replaceChildren(...stagesList);
}

function setCount(id, count) {
    element(id).textContent = count === undefined ? "—" : number.format(count);
}

function renderTable(name, rows, message) {
    const empty = element(`${name}-empty`);
    empty.hidden = rows.length > 0;
    empty.textContent = message;
    element(`${name}-table`).hidden = rows.length === 0;

    const fragment = document.createDocumentFragment();
    for (const row of rows) {
        fragment.append(row);
    }
    element(`${name}-rows`).replaceChildren(fragment);
}

function renderHosts(results, ready, failed) {
    const names = results.subdomains || [];
    const web = new Set(results.web_servers || []);
    const resolved = new Set(results.enabled_services || []);
    const hosts = [...new Set([...names, ...web, ...resolved])].sort(byName.compare);

    setCount("subdomain-count", ready ? names.length : undefined);
    const rows = hosts.map((host) => {
        const row = create("tr");
        const type = create("td");
        const webHost = web.has(host);
        const label = webHost ? "Web host" : resolved.has(host) ? "DNS resolved" : "Discovered";
        const badge = create("span", "host-type", label);
        if (webHost) {
            badge.dataset.kind = "web";
        }
        type.append(badge);
        row.append(create("td", "hostname", host), type);
        return row;
    });

    let message = "Waiting for subdomain discovery.";
    if (ready) {
        message = "No subdomains were found.";
    } else if (failed) {
        message = "The scan stopped before subdomain results were available.";
    }
    renderTable("hosts", rows, message);
}

function technologyBadge(name, detail) {
    const item = create("li", "technology");
    const logo = logoFor.get(name.toLowerCase().trim());
    if (logo) {
        const icon = document.createElementNS(svgNamespace, "svg");
        icon.setAttribute("aria-hidden", "true");
        icon.setAttribute("viewBox", "0 0 24 24");
        const use = document.createElementNS(svgNamespace, "use");
        use.setAttribute("href", `logos.svg#${logo}`);
        icon.append(use);
        item.append(icon);
    }
    const label = create("span", "technology-text", name);
    if (detail && detail.versions && detail.versions.length) {
        label.append(create("span", "technology-version", ` ${detail.versions.join(", ")}`));
    }
    if (detail && detail.categories && detail.categories.length) {
        item.title = detail.categories.join(", ");
    }
    item.append(label);
    return item;
}

function renderWeb(results, ready, failed) {
    const services = new Map(Object.entries(results.web_services || {}));
    const ports = new Map();
    for (const endpoints of Object.values(results.all_urls || {})) {
        for (const [url, port] of endpoints) {
            if (!services.has(url)) {
                services.set(url, {});
            }
            if (!ports.has(url)) {
                ports.set(url, new Set());
            }
            ports.get(url).add(port);
        }
    }

    const technologies = new Set();
    const rows = [...services.keys()].sort(byName.compare).map((url) => {
        const row = create("tr");
        const details = create("td");
        const detections = Object.entries(services.get(url) || {});
        if (detections.length) {
            const list = create("ul", "technologies");
            detections.sort(([first], [second]) => byName.compare(first, second));
            for (const [name, detail] of detections) {
                technologies.add(name.toLowerCase());
                list.append(technologyBadge(name, detail));
            }
            details.append(list);
        } else {
            details.append(create("span", "muted", "None detected"));
        }
        const portList = [...(ports.get(url) || [])].sort((first, second) => first - second);
        row.append(
            create("td", "endpoint", url),
            create("td", "port-list", portList.join(", ") || "—"),
            details
        );
        return row;
    });

    setCount("web-host-count", ready ? (results.web_servers || []).length : undefined);
    setCount("endpoint-count", ready ? services.size : undefined);
    setCount("technology-count", ready ? technologies.size : undefined);

    let message = "Waiting for the web service stage.";
    if (ready) {
        message = "No web services were found.";
    } else if (failed) {
        message = "The scan stopped before web service results were available.";
    }
    renderTable("web", rows, message);
}

function renderCloudEndpoints(results) {
    const endpoints = results.cloud_endpoints || [];
    element("cloud-endpoints").hidden = endpoints.length === 0;

    const rows = document.createDocumentFragment();
    for (const finding of endpoints) {
        const row = create("tr");
        row.append(
            create("td", "hostname", finding.endpoint),
            create("td", null, finding.provider),
            create("td", null, finding.service),
            create("td", null, finding.sources.join(", "))
        );
        rows.append(row);
    }
    element("cloud-rows").replaceChildren(rows);
}

function renderFindings(results, stage, failed) {
    element("findings").hidden = !stage;
    if (!stage) {
        return;
    }

    const rows = (results.vulnerable_takeover || []).map((finding) => {
        const row = create("tr");
        row.append(
            create("td", "hostname", finding.domain),
            create("td", null, finding.service),
            create("td", "hostname", finding.cname),
            create("td", null, finding.status ?? "—")
        );
        return row;
    });

    let message = "Waiting for the takeover check.";
    if (stage.status === "complete") {
        message = "No takeover findings were reported.";
    } else if (failed) {
        message = "The scan stopped before the takeover check finished.";
    }
    renderTable("findings", rows, message);
}

function render(state) {
    element("target").textContent = state.target;
    document.title = `${state.target} · SubSurfer`;
    renderPipeline(state.stages);

    const stages = new Map(state.stages.map((stage) => [stage.id, stage]));
    const failed = state.status === "failed";
    renderHosts(state.results, stages.get("discovery")?.status === "complete", failed);
    renderWeb(state.results, stages.get("web")?.status === "complete", failed);
    renderCloudEndpoints(state.results);
    renderFindings(state.results, stages.get("takeover"), failed);

    const outputPath = state.results.output_path;
    element("output-path").hidden = !outputPath;
    element("output-file").textContent = outputPath || "";
}

let revision;
async function poll() {
    try {
        const response = await fetch("state.json", { cache: "no-store" });
        if (!response.ok) {
            throw new Error("Scan status is unavailable");
        }
        const state = await response.json();
        if (state.revision !== revision) {
            render(state);
            revision = state.revision;
        }
        setScanStatus(state.status, scanState[state.status]);
        if (state.status !== "running") {
            return;
        }
    } catch {
        setScanStatus("failed", "Connection lost · retrying");
    }
    setTimeout(poll, 1000);
}

poll();
