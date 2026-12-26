"use strict";

const byId = id => document.getElementById(id);
const tabs = Array.from(document.querySelectorAll("[data-page]"));
const pageTitles = Object.fromEntries(tabs.map(tab => [tab.dataset.page, tab.textContent.trim()]));
const dateFormat = new Intl.DateTimeFormat("zh-CN", {dateStyle: "medium"});
const timeFormat = new Intl.DateTimeFormat("zh-CN", {hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false});
const labels = {tokyo: "东京", singapore: "新加坡", "los-angeles": "洛杉矶", frankfurt: "法兰克福",
  ai: "AI", streaming: "流媒体", "cn-direct": "CN直连", direct: "直连", proxy: "代理", block: "阻断"};
const showLabel = value => labels[value] || value || "—";
const displayDate = value => value ? dateFormat.format(new Date(value)) : "—";
const speeds = new Map();
const bandwidths = new Map();
let bandwidthRun = null;
let page = "overview";
let session;
let generation = 0;
let working = false;
let dnsFilter = "";
let dnsBody = null;
let dnsTab = "查询日志";
let routingDialog;
let routingSection;

function dom(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.filter(child => child !== null && child !== undefined));
  return node;
}

async function api(path, method = "GET", data) {
  const headers = {"Accept": "application/json"};
  if (method !== "GET") headers["X-Requested-With"] = "vey-ui";
  const upload = data instanceof Blob;
  if (data !== undefined) headers["Content-Type"] = upload ? "application/zip" : "application/json";
  const response = await fetch("/api/" + path, {
    method, headers, credentials: "same-origin", cache: "no-store",
    body: data === undefined || upload ? data : JSON.stringify(data)
  });
  const message = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && path !== "login") showLogin();
    throw new Error(message.error || "请求失败，请重试");
  }
  return message;
}

function notify(message, kind = "") {
  const notice = byId("notice");
  notice.className = kind;
  notice.textContent = message;
  if (routingDialog?.open) {
    const feedback = routingDialog.querySelector(".modal-status");
    feedback.className = "modal-status " + kind;
    feedback.textContent = message;
  }
}

function button(text, type, act) {
  const control = dom("button", type, text);
  control.type = "button";
  if (act) control.addEventListener("click", act);
  return control;
}

function badge(text, kind) {
  return dom("span", "badge" + (kind ? " " + kind : ""), text);
}

function statusBadge(mark) {
  const state = {"[ ✓ ]": ["运行中", "good"], "[ ✕ ]": ["未运行", "bad"], "[ - ]": ["未启用", ""], "[ ! ]": ["告警", "warn"]}[mark];
  const [message, kind] = state || ["未知", "warn"];
  const indicator = badge(message, kind);
  const dot = dom("span", "dot " + kind);
  dot.setAttribute("aria-hidden", "true");
  indicator.prepend(dot);
  return indicator;
}

function enabledBadge(enabled) {
  return enabled ? badge("已启用", "good") : badge("未启用", "");
}

function heading(title, accessory) {
  return dom("h2", "panel-head", dom("span", "", title), accessory);
}

function panel(title, content, accessory = null, wide = false) {
  return dom("section", "panel" + (wide ? " full" : ""), heading(title, accessory), content);
}

function kv(rows) {
  const body = dom("tbody");
  for (const [key, value] of rows) {
    const label = dom("th", "", key);
    label.scope = "row";
    body.append(dom("tr", "", label, dom("td", "", value ?? "—")));
  }
  return dom("div", "table-wrap", dom("table", "kv", body));
}

function table(columns, rows, empty = "暂无记录") {
  if (!rows || !rows.length) return dom("p", "empty", empty);
  const header = dom("tr");
  for (const name of columns) {
    const th = dom("th", "", name);
    th.scope = "col";
    header.append(th);
  }
  const body = dom("tbody");
  for (const row of rows) {
    body.append(dom("tr", "", ...row.map(value => dom("td", value?.tagName === "BUTTON" ? "actions-cell" : "", value ?? "—"))));
  }
  return dom("div", "table-wrap", dom("table", "", dom("thead", "", header), body));
}

function textField(title, name, opts = {}) {
  const input = dom("input");
  input.name = name;
  input.type = opts.type || "text";
  input.placeholder = opts.placeholder || "";
  input.required = opts.required || false;
  if (opts.value !== undefined) input.value = opts.value;
  if (input.type === "number") {
    input.min = "1";
    input.max = "65535";
  }
  return dom("label", "", dom("span", "", title), input);
}

function selectField(title, name, choices) {
  const input = dom("select");
  input.name = name;
  for (const [value, text] of choices) {
    const entry = dom("option", "", text);
    entry.value = value;
    input.append(entry);
  }
  return dom("label", "", dom("span", "", title), input);
}

function form(fields, submit, act, className = "form-grid") {
  const send = button(submit, "primary");
  send.type = "submit";
  const formNode = dom("form", className, ...fields, send);
  formNode.addEventListener("submit", event => {
    event.preventDefault();
    const data = new FormData(formNode);
    act(data, send);
  });
  return formNode;
}

function toggle(title, current, path, key = "enabled") {
  const input = dom("input");
  input.type = "checkbox";
  input.checked = !!current;
  input.addEventListener("change", async () => {
    const next = input.checked;
    if (!await act(input, path, "POST", {[key]: next})) input.checked = !next;
  });
  return dom("label", "toggle-row", dom("span", "", title), input);
}

async function act(trigger, endpoint, method = "POST", data, message = "更改已应用", onSuccess) {
  if (working) return false;
  working = true;
  trigger.disabled = true;
  byId("apply").disabled = true;
  notify("正在处理…");
  try {
    await api(endpoint, method, data);
    onSuccess?.();
    notify(message, "ok");
    await refreshPage();
    return true;
  } catch (error) {
    notify(error.message, "error");
    return false;
  } finally {
    working = false;
    trigger.disabled = false;
    byId("apply").disabled = false;
  }
}

function proxyControls() {
  const controls = [["重启代理", "restart"], ["关闭代理", "stop"], ["启动代理", "start"]];
  return controls.map(([title, action]) =>
    button(title, "btn-light-pill", event => {
      if (action !== "stop" || window.confirm("关闭代理服务？")) {
        act(event.currentTarget, "proxy", "POST", {action});
      }
    }));
}

let wanResult;
function exitStatus() {
  const result = dom("div", "kpi-meta", kv([
    ["直连", wanResult?.directIp ? dom("span", "mono", wanResult.directIp) : wanResult?.directError || "待检测"],
    ["代理", wanResult?.proxyIp ? dom("span", "mono", wanResult.proxyIp) : wanResult?.proxyError || "待检测"]
  ]));
  const trigger = button("检测", "btn-light-pill", async () => {
    trigger.disabled = true;
    notify("正在检测公网 IP…");
    try {
      wanResult = await api("wanip");
      notify("公网 IP 检测完成", "ok");
      await refreshPage();
    } catch (error) {
      notify(error.message, "error");
    } finally {
      trigger.disabled = false;
    }
  });
  return {result, trigger};
}

function kpi(title, iconPath, content, footer) {
  const ns = "http://www.w3.org/2000/svg";
  const icon = document.createElementNS(ns, "svg");
  icon.setAttribute("class", "kpi-watermark");
  icon.setAttribute("viewBox", "0 0 24 24");
  icon.setAttribute("fill", "none");
  icon.setAttribute("stroke", "currentColor");
  icon.setAttribute("stroke-width", "1.35");
  icon.setAttribute("stroke-linecap", "round");
  icon.setAttribute("stroke-linejoin", "round");
  icon.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", iconPath);
  icon.append(path);
  return dom("section", "kpi-card",
    dom("div", "kpi-body", icon, dom("h2", "", title), ...content),
    dom("div", "kpi-footer", ...footer));
}

async function kernelCard() {
  const info = await api("kernel");
  return panel("内核信息", kv([
    ["当前版本", info.kernel], ["发行版", [info.distro, info.codename].filter(Boolean).join(" ")],
    ["架构", info.arch], ["虚拟化", info.detectionKnown ? (info.virtualization || "裸机") : "未知"],
    ["容器", info.detectionKnown ? (info.container ? "是" : "否") : "未知"]
  ]));
}

async function overview(status) {
  const services = status.services;
  const active = services.filter(service => service.badge === "[ ✓ ]").length;
  const health = services.some(service => service.badge === "[ ✕ ]") ? "[ ✕ ]" :
    services.some(service => service.badge === "[ ! ]") ? "[ ! ]" : active ? "[ ✓ ]" : "[ - ]";
  const exit = exitStatus();
  const strip = dom("div", "kpi-grid",
    kpi("联网状态", "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M2 12h20M12 2a16 16 0 0 0 0 20M12 2a16 16 0 0 1 0 20",
      [exit.result], [exit.trigger]),
    kpi("版本检测", "M3 5h18v5H3z M3 14h18v5H3z M7 7.5h.01M7 16.5h.01",
      [dom("div", "kpi-value", "vey " + (status.version || "—")), dom("span", "kpi-meta mono", status.arch)],
      [dom("span", "kpi-meta", "核心服务 " + active + " / " + services.length)]),
    kpi("代理开关", "M7 7h13l-4-4m4 4-4 4M17 17H4l4-4m-4 4 4 4",
      [statusBadge(services.find(service => service.name === "Xray")?.badge || "[ - ]")], proxyControls()),
    kpi("系统状态", "M3 4h18v13H3z M8 21h8m-4-4v4 M7 8l3 2-3 2m6 0h4",
      [dom("span", "kpi-meta mono", status.kernel || "—"), statusBadge(health)],
      [dom("span", "role-label text-info", status.role.toUpperCase()), status.uptime || status.os || "—"]));
  const nodes = status.client ? api("nodes") : Promise.resolve([]);
  const [routes, resolver] = await Promise.all([routing(status, nodes), dns(status, nodes)]);
  const readiness = status.client ? ["geoip-lite.dat", "geosite-lite.dat"].map(name =>
    badge(name + (status.client.rules?.[name] ? " 就绪" : " 缺失"), status.client.rules?.[name] ? "good" : "warn")) : [];
  const runtime = panel("运行状态与规则", dom("div", "panel-body",
    dom("div", "inline-form", ...services.map(service => dom("span", "service-summary", service.name, statusBadge(service.badge)))),
    status.client ? dom("div", "inline-form rule-readiness mono", ...readiness) : null));
  return {view: dom("div", "", strip, dom("div", "grid", routes?.view, resolver.view || resolver, network(status), runtime)),
    after: () => {
      resolver.after?.();
      if (routes && routingDialog?.open) updateRoutingDialog(routes.sections, false);
    }};
}

const csv = input => String(input || "").split(",").map(item => item.trim()).filter(Boolean);

async function routing(status, nodeRequest) {
  if (!status.client) return null;
  const [nodes, policy] = await Promise.all([nodeRequest, api("routing")]);
  if (session.demo && nodes.length > 0 && speeds.size === 0) {
    for (const result of await api("nodes/speedtest", "POST", {})) speeds.set(result.tag, result);
  }
  const probe = button("Ping (TCP)", "btn-outline-success ping-bar", async () => {
    if (working) return;
    working = true;
    probe.disabled = true;
    notify("正在并发测速…");
    try {
      for (const result of await api("nodes/speedtest", "POST", {})) speeds.set(result.tag, result);
      notify("测速完成", "ok");
      await refreshPage();
    } catch (error) {
      notify(error.message, "error");
    } finally {
      probe.disabled = false;
      working = false;
    }
  });
  probe.disabled = !nodes.length;
  const bandwidthText = dom("span", "muted bandwidth-progress", bandwidthRun?.progress || "");
  bandwidthText.setAttribute("role", "status");
  const bandwidth = button("全部带宽测速", "secondary small bandwidth-trigger", () => measureNodes(nodes));
  bandwidth.disabled = !nodes.length || !!bandwidthRun;
  const nodeRows = nodes.map(node => {
    const speed = speeds.get(node.tag);
    const host = node.host.includes(":") ? "[" + node.host + "]" : node.host;
    const cell = dom("span", "mono bandwidth-value", bandwidthBadge(node.tag));
    cell.dataset.bandwidthTag = node.tag;
    const measure = button("测带宽", "secondary small bandwidth-trigger", () => measureNodes([node]));
    measure.disabled = !!bandwidthRun;
    const makePrimary = node.primary ? null : button("设为主节点", "secondary small", event =>
      act(event.currentTarget, "nodes/use", "POST", {tag: node.tag}));
    const latency = speed?.ok ? badge(speed.totalMs.toFixed(1) + " ms", speed.totalMs < 80 ? "good" : speed.totalMs <= 200 ? "warn" : "bad") : "—";
    if (speed?.ok) latency.title = "TCP " + speed.tcpMs.toFixed(1) + "ms / TLS " + speed.tlsMs.toFixed(1) + "ms";
    return [dom("span", "inline-form", showLabel(node.tag), node.doh ? badge("DoH", "info") : null),
      dom("span", "mono", host + ":" + node.port), latency,
      cell,
      speed && !speed.ok ? badge("探测失败", "bad") : node.primary ? badge("主节点", "good") :
        speed ? badge("可用", "good") : badge("待测速", ""),
      dom("div", "inline-form node-actions", measure, makePrimary)];
  });
  const groups = policy.groups || [];
  const choices = [["outbound:direct", "直连"], ["outbound:proxy", "代理"], ["outbound:block", "阻断"],
    ...groups.map(group => ["group:" + group.tag, showLabel(group.tag)]),
    ...nodes.map(node => ["outbound:" + node.tag, showLabel(node.tag)])];
  const bindings = new Map((policy.presets || []).map(rule => [rule.name, rule]));
  const sections = Object.entries(presetCategories).map(([category, title]) => {
    const presets = (policy.presetCatalog || []).filter(preset => preset.category === category);
    if (!presets.length) return null;
    return dom("section", "preset-section", dom("h3", "", title),
      dom("div", "preset-grid", ...presets.map(preset => presetCard(preset, bindings.get(preset.name), choices))));
  });
  const lanRows = (policy.lan || []).map(rule => [rule.name, dom("span", "mono", (rule.source || []).join("、")),
    showLabel(rule.group || rule.outbound), deleteButton("routing/lan", {name: rule.name})]);
  const lanForm = form([textField("设备规则名", "name", {required: true}),
    textField("源 IP 或 CIDR（逗号分隔）", "source", {required: true, placeholder: "192.168.1.20, 192.168.2.0/24"}),
    selectField("出站或策略组", "target", choices)], "新增设备规则", (values, send) =>
    act(send, "routing/lan", "POST", {name: values.get("name").trim(), source: csv(values.get("source")), ...routingTarget(values)}));
  const ruleRows = (policy.rules || []).map((rule, index) => [
    String(index + 1), dom("span", "mono", (rule.source || []).join("、")),
    dom("span", "mono", [...(rule.domain || []), ...(rule.ip || [])].join(" · ")),
    showLabel(rule.group || rule.outbound), deleteButton("routing/rules", {index: index + 1})
  ]);
  const ruleForm = form([
    textField("源 IP 或 CIDR", "source", {placeholder: "192.168.1.20"}),
    textField("域名匹配", "domain", {placeholder: "geosite:openai"}),
    textField("目标 IP 匹配", "ip", {placeholder: "geoip:cn"}),
    selectField("出站或策略组", "target", choices)
  ], "新增规则", (values, send) => act(send, "routing/rules", "POST", {
    domain: csv(values.get("domain")), ip: csv(values.get("ip")), source: csv(values.get("source")), ...routingTarget(values)
  }));
  const editors = {
    presets: ["预定义分流", bindings.size, () => dom("div", "panel-body", ...sections)],
    groups: ["策略组", groups.length, () => routingGroups(groups, nodes)],
    lan: ["局域网分流", lanRows.length, () =>
      editingPanel("局域网设备分流", ["规则", "源 IP 或 CIDR", "目标", "操作"], lanRows, lanForm)],
    rules: ["自定义分流", ruleRows.length, () =>
      editingPanel("自定义分流", ["序号", "源 IP 或 CIDR", "域名与目标 IP", "目标", "操作"], ruleRows, ruleForm)]
  };
  const openers = Object.entries(editors).map(([key, [title, count]]) =>
    button(title + " (" + count + ")", "secondary small", () => {
      routingSection = key;
      updateRoutingDialog(editors, true);
    }));
  return {view: panel("节点列表", dom("div", "", probe,
    table(["节点", "地址", "延迟", "带宽", "状态", "操作"], nodeRows)),
    dom("div", "inline-form", ...openers, bandwidth, bandwidthText), true), sections: editors};
}

function updateRoutingDialog(editors, open) {
  if (!routingDialog) {
    routingDialog = dom("dialog", "modal-backdrop");
    routingDialog.setAttribute("aria-labelledby", "routing-modal-title");
    routingDialog.addEventListener("click", event => {
      if (event.target === routingDialog) routingDialog.close();
    });
    document.body.append(routingDialog);
  }
  const [title, , render] = editors[routingSection];
  const name = dom("h2", "", title);
  name.id = "routing-modal-title";
  const close = button("关闭", "secondary small", () => routingDialog.close());
  const notice = byId("notice");
  const feedback = dom("p", "modal-status " + notice.className, notice.textContent);
  feedback.setAttribute("role", "status");
  const offset = open ? 0 : routingDialog.querySelector(".modal-body").scrollTop;
  const body = dom("div", "modal-body", feedback, render());
  routingDialog.replaceChildren(dom("div", "modal-dialog", dom("div", "panel-head", name, close), body));
  if (open && !routingDialog.open) routingDialog.showModal();
  close.focus();
  body.scrollTop = offset;
}

function nodeAddress(value) {
  const input = value.trim();
  let host = input;
  let port = "443";
  if (input.startsWith("[")) {
    const match = /^\[([^\]]+)\](?::([0-9]+))?$/.exec(input);
    if (!match || !match[1].includes(":")) throw new Error("IPv6 地址格式无效");
    host = match[1];
    port = match[2] || port;
  } else if (input.split(":").length === 2) {
    [host, port] = input.split(":");
  }
  if (!host || /[\s\[\]@/?#]/.test(host) || !/^[0-9]+$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
    throw new Error("节点地址或端口无效");
  }
  if (host.includes(":")) {
    try {
      new URL("http://[" + host + "]");
    } catch {
      throw new Error("IPv6 地址格式无效");
    }
  }
  return {host, port: Number(port)};
}

async function nodes(status) {
  if (!status.client) return panel("节点编辑", dom("p", "empty", "客户端角色可管理节点。"));
  const list = await api("nodes");
  const columns = ["序号", "节点地址", "节点名", "UUID", "PATH", "操作"];
  const input = (name, options) => {
    const field = textField(name, "", options).querySelector("input");
    field.setAttribute("aria-label", name);
    return field;
  };
  const rows = list.map((node, index) => {
    const host = node.host.includes(":") ? "[" + node.host + "]" : node.host;
    const name = input("节点名", {value: node.tag});
    const rename = button("保存名", "secondary small", event => renameNode(event.currentTarget, node.tag, name.value.trim()));
    name.addEventListener("keydown", event => {
      if (event.key === "Enter") {
        event.preventDefault();
        rename.click();
      }
    });
    return [index + 1, dom("div", "inline-form", dom("span", "mono", host + ":" + node.port),
      node.tls ? badge("TLS", "info") : null),
      dom("div", "input-group", name, rename), dom("span", "mono", "••••••••"),
      node.path || "—", button("删除", "danger small", event => deleteNode(event.currentTarget, node.tag))];
  });

  const display = dom("div", "node-editor");
  const editor = dom("form");
  const add = button("添加", "primary small", () => {
    const address = input("节点地址", {required: true, placeholder: "域名:端口"});
    const name = input("节点名", {required: true, placeholder: "例如 hk-1"});
    const uuid = input("UUID", {required: true, placeholder: "VLESS UUID", type: "password"});
    uuid.autocomplete = "off";
    const path = input("PATH", {placeholder: "/xhttp"});
    const tls = button("tls", "input-group-append secondary small", () =>
      tls.setAttribute("aria-pressed", String(tls.getAttribute("aria-pressed") !== "true")));
    tls.title = "启用 TLS";
    tls.setAttribute("aria-pressed", "true");
    const save = button("保存", "primary small");
    save.type = "submit";
    const cancel = button("取消", "secondary small", () => {
      editor.remove();
      showRows();
      add.disabled = false;
      add.focus();
    });
    const draft = [list.length + 1, dom("div", "input-group", address, tls), name, uuid, path,
      dom("div", "inline-form node-actions", save, cancel)];
    editor.replaceChildren(table(columns, [...rows, draft]));
    display.replaceChildren(editor);
    add.disabled = true;
    editor.onsubmit = event => {
      event.preventDefault();
      try {
        const endpoint = nodeAddress(address.value);
        act(save, "nodes", "POST", {tag: name.value.trim(), ...endpoint, uuid: uuid.value.trim(),
          path: path.value.trim() || "/xhttp", tls: tls.getAttribute("aria-pressed") === "true"}, "已添加节点",
          () => { uuid.value = ""; });
      } catch (error) {
        notify(error.message, "error");
      }
    };
    address.focus();
  });
  const showRows = () => display.replaceChildren(table(columns, rows));
  showRows();
  return panel("节点编辑", display, add);
}

function renameNode(trigger, oldTag, newTag) {
  if (!newTag || newTag === oldTag) return;
  act(trigger, "nodes/rename", "POST", {oldTag, newTag}, "节点已重命名", () => {
    for (const results of [speeds, bandwidths]) {
      results.delete(newTag);
      if (results.has(oldTag)) {
        results.set(newTag, {...results.get(oldTag), tag: newTag});
        results.delete(oldTag);
      }
    }
  });
}

function deleteNode(trigger, tag) {
  if (working || !window.confirm("删除节点 “" + tag + "”？")) return;
  act(trigger, "nodes", "DELETE", {tag}, "节点已删除", () => {
    speeds.delete(tag);
    bandwidths.delete(tag);
  });
}

function bandwidthBadge(tag) {
  const result = bandwidths.get(tag);
  if (!result) return "—";
  if (result.pending) return badge("测速中…", "info");
  if (result.error) {
    const failed = badge("失败", "bad");
    failed.title = result.error;
    return failed;
  }
  const mbps = Number(result.mbps);
  return badge(mbps.toFixed(2) + " Mbps", mbps >= 50 ? "good" : mbps >= 10 ? "warn" : "bad");
}

async function measureNodes(nodes) {
  if (working || !nodes.length) return;
  const run = {progress: ""};
  bandwidthRun = run;
  working = true;
  const controls = byId("content");
  const setProgress = text => {
    run.progress = text;
    for (const item of controls.querySelectorAll(".bandwidth-progress")) item.textContent = text;
  };
  const updateCell = tag => {
    for (const cell of controls.querySelectorAll("[data-bandwidth-tag]")) {
      if (cell.dataset.bandwidthTag === tag) cell.replaceChildren(bandwidthBadge(tag));
    }
  };
  for (const trigger of controls.querySelectorAll(".bandwidth-trigger")) trigger.disabled = true;
  try {
    let failures = 0;
    for (const [index, node] of nodes.entries()) {
      if (bandwidthRun !== run) break;
      setProgress("测速中 (" + (index + 1) + "/" + nodes.length + ")…");
      bandwidths.set(node.tag, {pending: true});
      updateCell(node.tag);
      let result;
      try {
        result = await api("nodes/bandwidth", "POST", {tag: node.tag});
      } catch (error) {
        result = {error: error.message};
      }
      if (bandwidthRun !== run) break;
      if (result.error) failures++;
      bandwidths.set(node.tag, result);
      updateCell(node.tag);
    }
    if (bandwidthRun === run) {
      setProgress(nodes.length + " 个节点已完成" + (failures ? "，" + failures + " 个失败" : ""));
    }
  } finally {
    if (bandwidthRun === run) {
      bandwidthRun = null;
      working = false;
      for (const trigger of controls.querySelectorAll(".bandwidth-trigger")) trigger.disabled = false;
    }
  }
}

const presetCategories = {ai: "AI 大模型", streaming: "流媒体", social: "社交与开发", direct: "直连加速与拦截"};

function presetCard(preset, binding, choices) {
  const label = preset.label || preset.name;
  const select = dom("select", "preset-target");
  select.setAttribute("aria-label", label + "的分流目标");
  const current = binding ? (binding.group ? "group:" + binding.group : "outbound:" + binding.outbound) : "";
  const options = [["", "未启用（默认）"], ...choices];
  if (current && !options.some(([value]) => value === current)) options.push([current, "当前绑定不可选"]);
  for (const [value, title] of options) {
    const option = dom("option", "", title);
    option.value = value;
    select.append(option);
  }
  select.value = current;
  select.addEventListener("change", async () => {
    const value = select.value;
    const data = {name: preset.name};
    if (value) {
      const [field, tag] = value.split(":");
      data[field] = tag;
    }
    if (!await act(select, "routing/presets", value ? "POST" : "DELETE", data)) {
      select.value = current;
    }
  });
  const matches = [...(preset.domain || []), ...(preset.ip || [])];
  const tag = preset.name === "hdh"
    ? dom("span", "preset-tag hdh", dom("span", "hbo", "HBO"), dom("span", "disney-plus", "Disney+"), dom("span", "hulu", "Hulu"))
    : dom("span", "preset-tag " + preset.name, label);
  tag.title = label;
  return dom("div", "preset-entry",
    dom("div", "input-group" + (binding ? " active" : ""), tag, select),
    preset.hint ? dom("div", "preset-hint", preset.hint) : null,
    dom("details", "preset-matches mono", dom("summary", "", "匹配规则 · " + matches.length),
      ...matches.map(match => dom("span", "", match))));
}

function routingGroups(groups, nodes) {
  const editor = dom("div");
  function edit(group) {
    const members = new Set(group?.nodes || []);
    const checks = nodes.map(node => {
      const input = dom("input");
      input.type = "checkbox";
      input.name = "nodes";
      input.value = node.tag;
      input.checked = members.has(node.tag);
      return dom("label", "", input, showLabel(node.tag));
    });
    const tag = textField("组名", "tag", {required: true, value: group?.tag});
    tag.querySelector("input").readOnly = !!group;
    const strategy = selectField("策略", "strategy", [
      ["leastPing", "最低延迟"], ["random", "随机"], ["roundRobin", "轮询"]
    ]);
    strategy.querySelector("select").value = group?.strategy || "leastPing";
    if (!strategy.querySelector("select").value) strategy.querySelector("select").value = "leastPing";
    const fields = [tag, strategy, dom("fieldset", "group-members", dom("legend", "", "成员节点"),
      checks.length ? dom("div", "node-choices", ...checks) : dom("span", "muted", "暂无可选节点"))];
    const controls = form(fields, group ? "保存策略组" : "新增策略组", (values, send) =>
      act(send, "routing/groups", group ? "PUT" : "POST", {
        tag: values.get("tag").trim(), nodes: values.getAll("nodes"), strategy: values.get("strategy")
      }));
    if (group) controls.append(button("取消编辑", "secondary", () => edit(null)));
    editor.replaceChildren(controls);
  }
  edit(null);
  const rows = groups.map(group => [
    showLabel(group.tag), group.strategy || "leastPing",
    (group.nodes || []).map(showLabel).join("、") || "—",
    dom("div", "inline-form",
      button("编辑", "secondary small", () => {
        edit(group);
        editor.querySelector("input").focus();
      }),
      deleteButton("routing/groups", {tag: group.tag}))
  ]);
  return editingPanel("策略组管理", ["策略组", "策略", "节点", "操作"], rows, editor);
}

function routingTarget(values) {
  const [field, tag] = String(values.get("target")).split(":");
  return {[field]: tag};
}

function deleteButton(path, data) {
  return button("删除", "danger small", event => act(event.currentTarget, path, "DELETE", data));
}

function editingPanel(title, columns, rows, controls) {
  const card = panel(title, table(columns, rows), null, true);
  card.append(dom("div", "panel-body", controls));
  return card;
}

function fillDNS(logs, target) {
  if (!target || !target.isConnected) return;
  const blocked = logs.filter(entry => entry.blocked).length;
  target.counts.textContent = "已解析 " + logs.filter(entry => !entry.blocked && entry.result === "ok").length + " / 已拦截 " + blocked;
  const filter = dnsFilter.toLowerCase();
  const names = {ok: "已解析", blocked: "已拦截", nxdomain: "域名不存在", servfail: "上游失败", refused: "已拒绝", format: "格式错误", unknown: "未知"};
  const rows = logs.slice().reverse().map(entry => {
    const when = entry.time && !entry.time.startsWith("0001-") ? timeFormat.format(new Date(entry.time)) : "—";
    return {entry, when, result: names[entry.result] || "未知"};
  }).filter(row => [row.entry.domain, row.entry.type, row.result, row.when].join(" ").toLowerCase().includes(filter))
    .map(row => [row.when, dom("span", "mono", row.entry.domain), row.entry.type || "—",
      badge(row.result, row.entry.blocked ? "bad" : row.entry.result === "ok" ? "good" : "warn")]);
  target.replaceChildren(table(["时间", "查询域名", "类型", "结果"], rows, "暂无匹配的查询日志"));
}

async function refreshDNS() {
  if (!dnsBody || page !== "overview" || working || document.hidden) return;
  const target = dnsBody;
  try {
    const logs = await api("dns/logs");
    if (target === dnsBody && page === "overview") {
      target.logs = logs;
      fillDNS(logs, target);
    }
  } catch (error) {
    notify(error.message, "error");
  }
}

function domainList(title, list, entries) {
  const rows = (entries || []).map(domain => [dom("span", "mono", domain),
    button("删除", "danger small", event => act(event.currentTarget, "adblock", "POST", {list, domain, add: false}))]);
  const add = form([textField("域名", "domain", {placeholder: "example.com", required: true})],
    "添加", (data, send) => act(send, "adblock", "POST", {list, domain: data.get("domain").trim(), add: true}));
  const card = panel(title, table(["域名", "操作"], rows, "暂未添加域名"));
  card.append(dom("div", "panel-body", add));
  return card;
}

async function dns(status, nodeRequest) {
  if (status.landing || status.relay) return panel("DNS 与去广告", dom("p", "empty", "此角色未部署 DNS 服务。"));
  const cfg = await api("dns");
  const modes = {node: "节点自建 DoH", fallback: "经代理访问备用 DoH", unbound: "Unbound 递归", upstream: "指定上游"};
  const resolver = panel("DNS 上游", kv([["解析模式", modes[cfg.mode] || "—"],
    ["上游数量", String(cfg.upstreams || 0)], ["DNS 服务", statusBadge(status.services.find(service =>
      service.name === (status.client ? "mosdns" : "DoH 桥"))?.badge)]]));
  if (!status.client) return panel("DNS 与去广告", resolver, null, true);
  const [logs, hosts, nodes] = await Promise.all([api("dns/logs"), api("hosts"), nodeRequest]);
  const control = dom("input");
  control.type = "search";
  control.value = dnsFilter;
  control.placeholder = "筛选域名、类型或结果";
  control.setAttribute("aria-label", "筛选 DNS 日志");
  const output = dom("div", "dns-log");
  output.logs = logs;
  control.addEventListener("input", () => {
    dnsFilter = control.value;
    fillDNS(output.logs, output);
  });
  output.counts = dom("span", "muted");
  output.counts.setAttribute("aria-live", "polite");
  const query = dom("div", "", dom("div", "panel-body inline-form", control,
    button("刷新日志", "secondary", refreshDNS)), output);
  const hostCard = editingPanel("自定义内网 Hosts", ["域名", "IP", "操作"], hosts.map(h =>
    [h.domain, h.ip, deleteButton("hosts", {domain: h.domain})]),
    form([textField("域名", "domain", {required: true}), textField("IP 地址", "ip", {required: true})],
      "新增 Hosts", (v, send) => act(send, "hosts", "POST", {domain: v.get("domain").trim(), ip: v.get("ip").trim()})));
  const allowBlock = dom("div", "panel-body grid",
    domainList("白名单", "allow", cfg.allow), domainList("黑名单", "block", cfg.block));
  const entries = [["查询日志", query], ["黑白名单", allowBlock], ["内网 Hosts", dom("div", "panel-body", hostCard)]];
  const switches = entries.map(([title, section], i) => {
    section.id = "dns-tab-" + i;
    const tab = button(title, "secondary small", () => {
      dnsTab = title;
      selectDNS();
    });
    tab.setAttribute("aria-controls", section.id);
    return tab;
  });
  function selectDNS() {
    entries.forEach(([title, section], i) => {
      section.hidden = title !== dnsTab;
      switches[i].setAttribute("aria-pressed", String(!section.hidden));
    });
  }
  selectDNS();
  const source = nodes.find(node => node.primary && node.doh) || nodes.find(node => node.doh);
  const upstream = source ? "自建 DoH · " + showLabel(source.tag) + "（默认 /dq）" : modes[cfg.mode] || "—";
  const toolbar = dom("div", "dns-toolbar inline-form", badge(upstream, source ? "info" : ""),
    toggle("去广告", cfg.adblock, "adblock"), output.counts);
  return {view: panel("DNS 与去广告", dom("div", "", dom("div", "dns-tabs inline-form", ...switches),
    ...entries.map(([, section]) => section)), toolbar, true), after: () => {
    dnsBody = output;
    fillDNS(logs, output);
  }};
}

async function forward(status) {
  if (status.landing) return panel("落地入口", kv([
    ["XHTTP 端口", String(status.landing.listenPort)], ["TCP 直达", String(status.landing.tcpPort || "未启用")]
  ]));
  const [forwards, rproxy, fwd] = await Promise.all([
    api("forwards"),
    status.client || status.relay ? api("rproxy") : null,
    status.client ? api("fwd") : null
  ]);
  const rows = (forwards || []).map(rule => [rule.name, String(rule.listenPort), rule.targetHost + ":" + rule.targetPort,
    rule.proto || "tcp", button("删除", "danger small",
      event => act(event.currentTarget, "forwards", "DELETE", {name: rule.name}))]);
  const create = form([
    textField("规则名称", "name", {required: true}), textField("监听端口", "listenPort", {required: true, type: "number"}),
    textField("目标主机", "targetHost", {required: true}), textField("目标端口", "targetPort", {required: true, type: "number"}),
    selectField("协议", "proto", [["tcp", "TCP"], ["udp", "UDP"], ["tcp,udp", "TCP + UDP"]])
  ], "新增转发", (data, send) => act(send, "forwards", "POST", {
    name: data.get("name").trim(), listenPort: Number(data.get("listenPort")), targetHost: data.get("targetHost").trim(),
    targetPort: Number(data.get("targetPort")), proto: data.get("proto")
  }));
  const card = panel("L4 转发", table(["名称", "监听端口", "目标", "协议", "操作"], rows), null, true);
  card.append(dom("div", "panel-body", create));
  return dom("div", "grid",
    fwd ? fwdCard("fwd0", fwd.fwd0) : null,
    fwd ? fwdCard("fwd1", fwd.fwd1) : null,
    rproxy ? rproxyCard(rproxy) : null, card);
}

async function ddns(status) {
  const dynamic = panel("动态 DNS", dom("div", "",
    toggle("启用动态 DNS", status.ddns, "ddns"),
    dom("p", "panel-body muted", "公网地址变化时更新 DNS 记录。域名和凭据在终端配置。")));
  return dom("div", "grid", dynamic, status.client ? wgCard(await api("wg")) : null);
}

function wgCard(wg) {
  const controls = wg.endpoint ? toggle("WireGuard", wg.enabled, "wg/toggle")
    : form([textField("公网端点主机", "endpoint", {required: true})], "启用 WireGuard",
        (v, send) => act(send, "wg/toggle", "POST", {enabled: true, endpoint: v.get("endpoint").trim()}));
  const peers = editingPanel("WireGuard Peer", ["名称", "地址", "操作"], (wg.peers || []).map(p =>
    [p.name, p.address, deleteButton("wg/peers", {name: p.name})]),
    form([textField("Peer 名称", "name", {required: true}),
      textField("地址（可选）", "address", {placeholder: "自动分配 /32"}),
      textField("Peer 公钥（可选）", "publicKey")], "新增 Peer", (v, send) =>
      act(send, "wg/peers", "POST", {name: v.get("name").trim(), address: v.get("address").trim(),
        publicKey: v.get("publicKey").trim()})));
  return panel("WireGuard", dom("div", "",
    kv([["端点", wg.endpoint], ["接口", wg.interface], ["子网", wg.subnet],
      ["监听端口", wg.listenPort || "—"], ["公开端口", wg.publicPort || "—"], ["MTU", wg.mtu || "—"], ["状态", enabledBadge(wg.enabled)]]),
    dom("div", "panel-body", controls), peers), null, true);
}

function rproxyCard(info) {
  const client = info.role === "client";
  const fields = [textField("映射名", "name", {required: true}),
    textField("外部端口", "extPort", {required: true, type: "number"}),
    selectField("协议", "proto", [["tcp","TCP"],["udp","UDP"],["tcp,udp","TCP + UDP"]]),
    textField("标签（可选）", "tag")];
  if (client) fields.push(textField("目标主机", "targetHost", {required: true}),
    textField("目标端口", "targetPort", {required: true, type: "number"}));
  const rows = (info.mappings || []).map(m => [m.name, String(m.extPort),
    client ? m.targetHost + ":" + m.targetPort : m.tag, m.proto || "tcp",
    deleteButton("rproxy/mappings", {name: m.name})]);
  const card = editingPanel("Rproxy 内网穿透",
    ["映射", "外部端口", client ? "目标" : "标签", "协议", "操作"], rows,
    form(fields, "新增映射", (v, send) => {
      const request = {name:v.get("name").trim(), extPort:Number(v.get("extPort")), tag:v.get("tag").trim(), proto:v.get("proto")};
      if (client) Object.assign(request, {targetHost:v.get("targetHost").trim(), targetPort:Number(v.get("targetPort"))});
      act(send,"rproxy/mappings","POST",request);
    }));
  card.append(dom("div","panel-body inline-form", enabledBadge(info.enabled),
    info.host ? info.host + ":" + info.port : null,
    info.enabled ? button("停用 Rproxy","danger small",event=>{
      if (window.confirm("停用当前反向穿透？")) act(event.currentTarget,"rproxy/disable","POST",{});
    }) : null));
  return card;
}

function fwdCard(which, info) {
  const title = which === "fwd0" ? "FWD0 · 默认中转线" : "FWD1 · 并行中转线";
  if (!info?.configured) return panel(title, dom("p", "empty", "尚未配置。"));
  const controls = dom("div","panel-body inline-form",
    form([selectField("传输","transport",[[info.transport,info.transport],...["xhttp","tcp"]
      .filter(t=>t!==info.transport).map(t=>[t,t])])],"切换传输",(v,send)=>
      act(send,"fwd/transport","POST",{which,transport:v.get("transport")}),"inline-form"),
    info.enabled ? button("停用", "danger small", event=>{
      if (window.confirm("停用 " + which.toUpperCase() + "？")) act(event.currentTarget,"fwd/disable","POST",{which});
    }) : null);
  return panel(title, dom("div","",kv([["状态",enabledBadge(info.enabled)],["域名",info.domain],["公开端口",String(info.publicPort || "—")],
    ["用户数",String(info.users)]]),controls));
}

function network(status) {
  const general = [toggle("IPv6 双栈", status.ipv6, "ipv6")];
  if (status.server || status.landing) general.push(toggle("WARP 出站", (status.server || status.landing).warp, "warp"));
  const cards = [panel("网络设置", dom("div", "toggle-list", ...general))];
  if (status.client) {
    const perf = status.client.perf;
    const performance = panel("转发与队列", dom("div", "toggle-list",
      toggle("CN 内核直连", perf.cnDirect, "perf", "cnDirect"),
      toggle("flowtable 转发加速", perf.flowtable, "perf", "flowtable"),
      toggle("CAKE 队列管理", perf.cake, "perf", "cake")));
    performance.append(dom("div", "panel-body", form([
      textField("CAKE 带宽", "bandwidth", {value: perf.cakeBandwidth || "", placeholder: "例如 500mbit"})
    ], "设置带宽", (data, send) => act(send, "perf", "POST", {cakeBandwidth: data.get("bandwidth").trim()}))));
    cards.push(performance);
  }
  return panel("网络与转发加速", dom("div", "network-settings", ...cards));
}

async function update(status) {
  const certificate = await api("cert");
  const ssl = [
    ["主题", certificate?.subject], ["域名", certificate?.dnsNames?.join("、")],
    ["生效日期", displayDate(certificate?.notBefore)], ["到期日期", displayDate(certificate?.notAfter || status.sslExpiry)]
  ];
  const actions = dom("div", "toggle-list", toggle("自动更新", status.autoUpdate, "autoupdate"));
  const services = panel("系统任务", actions);
  const archive = dom("input");
  archive.type = "file";
  archive.name = "certificate";
  archive.accept = ".zip,application/zip";
  archive.required = true;
  const importForm = session.required || session.demo ? form([dom("label", "", "SSL 证书包 (.zip)", archive)], "导入证书", (values, send) => {
    const upload = values.get("certificate");
    if (upload.size > 2 * 1024 * 1024) {
      notify("证书包不得超过 2 MiB", "error");
      return;
    }
    act(send, "cert/import", "POST", upload, "证书已导入");
  }) : "请先在终端配置 Web UI 用户。";
  const passwords = [["当前密码", "currentPassword", "current-password"], ["新密码", "newPassword", "new-password"],
    ["确认新密码", "confirmPassword", "new-password"]].map(([title, name, completion]) => {
    const field = textField(title, name, {type: "password", required: name !== "currentPassword" || session.required});
    field.querySelector("input").autocomplete = completion;
    return field;
  });
  const passwordForm = form(passwords, "更新密码", (values, send) => {
    const newPassword = values.get("newPassword");
    if ([...newPassword].length < 8 || newPassword !== values.get("confirmPassword")) {
      notify("新密码至少需要 8 个字符，且两次输入必须一致", "error");
      return;
    }
    act(send, "ui/passwd", "POST", {currentPassword: values.get("currentPassword"), newPassword},
      session.demo ? "演示：密码已验证" : "管理密码已更新", () => send.form.reset());
  });
  const passwordPanel = panel("管理密码", dom("div", "panel-body", session.required || session.demo ? passwordForm :
    "请先在终端配置 Web UI 用户。"));
  const download = dom("a", "download-link", "导出配置备份 (.zip)");
  download.href = "/api/backup";
  download.download = "vey-backup.zip";
  const file = dom("input");
  file.type = "file";
  file.name = "archive";
  file.accept = ".zip,application/zip";
  file.required = true;
  const backup = panel("配置备份", dom("div","panel-body",
    download, dom("p","muted","网页导出仅含脱敏配置。恢复时使用本机现有凭据，上传上限为 10 MB。"),
    form([dom("label","",dom("span","","备份文件"),file)],"上传备份恢复",(v,send)=>{
      const archive = v.get("archive");
      if (archive.size > 10 * 1024 * 1024) { notify("备份不得超过 10 MB","error"); return; }
      if (window.confirm("恢复备份会覆盖配置并重新应用，是否继续？")) act(send,"backup/restore","POST",archive);
    })));
  services.append(dom("div","panel-body",button("重启系统","danger",event=>{
    if (window.confirm("确认重启系统？连接会暂时断开。")) act(event.currentTarget,"reboot","POST",{confirm:true},"重启请求已发送");
  })));
  const sslBadge = certificate ? badge(certificate.selfSigned ? "自签证书" : "正式证书", certificate.selfSigned ? "warn" : "good") :
    statusBadge(status.sslStatus);
  return dom("div", "grid", panel("SSL 证书", dom("div", "", kv(ssl), dom("div", "panel-body", importForm)), sslBadge),
    passwordPanel, services, backup, await kernelCard());
}

const layouts = {overview, forward, ddns, nodes, update};

async function refreshPage() {
  const id = ++generation;
  const selected = page;
  try {
    const status = await api("status");
    const rendered = await layouts[selected](status);
    if (id !== generation) return;
    byId("role").textContent = status.role.toUpperCase();
    byId("role").hidden = false;
    byId("page-title").textContent = pageTitles[selected];
    byId("content").replaceChildren(rendered.view || rendered);
    dnsBody = null;
    if (rendered.after) rendered.after();
  } catch (error) {
    if (id === generation) notify(error.message, "error");
  }
}

function showLogin() {
  generation++;
  if (routingDialog?.open) routingDialog.close();
  byId("startup").hidden = true;
  byId("dashboard").hidden = true;
  byId("navigation").hidden = true;
  byId("actions").hidden = true;
  byId("logout").hidden = true;
  byId("role").hidden = true;
  byId("login").hidden = false;
  byId("password").value = "";
  byId("username").focus();
}

async function start() {
  session = await api("session");
  byId("startup").hidden = true;
  byId("demo").hidden = !session.demo;
  if (!session.authenticated) {
    showLogin();
    return;
  }
  byId("login").hidden = true;
  byId("dashboard").hidden = false;
  byId("navigation").hidden = false;
  byId("actions").hidden = false;
  byId("logout").hidden = !session.required;
  await refreshPage();
}

for (const tab of tabs) {
  tab.addEventListener("click", () => {
    page = tab.dataset.page;
    if (narrowWorkspace.matches) setSidebarCollapsed(true);
    for (const item of tabs) {
      if (item === tab) item.setAttribute("aria-current", "page");
      else item.removeAttribute("aria-current");
    }
    byId("page-title").textContent = pageTitles[page];
    byId("content").replaceChildren(dom("p", "empty", "正在读取…"));
    refreshPage();
  });
}
const sidebarToggle = byId("sidebar-toggle");
function setSidebarCollapsed(collapsed) {
  document.body.classList.toggle("sidebar-collapsed", collapsed);
  sidebarToggle.setAttribute("aria-expanded", String(!collapsed));
  sidebarToggle.setAttribute("aria-label", collapsed ? "展开侧栏" : "折叠侧栏");
}
const narrowWorkspace = window.matchMedia("(max-width: 730px)");
setSidebarCollapsed(narrowWorkspace.matches);
narrowWorkspace.addEventListener("change", event => setSidebarCollapsed(event.matches));
sidebarToggle.addEventListener("click", () =>
  setSidebarCollapsed(!document.body.classList.contains("sidebar-collapsed")));

document.querySelector(".breadcrumb-home").addEventListener("click", () =>
  tabs.find(tab => tab.dataset.page === "overview").click());
byId("refresh").addEventListener("click", refreshPage);
byId("apply").addEventListener("click", event => act(event.currentTarget, "apply", "POST", undefined, "配置已应用"));
byId("logout").addEventListener("click", async () => {
  try {
    await api("logout", "POST");
    speeds.clear();
    bandwidths.clear();
    if (bandwidthRun) {
      bandwidthRun = null;
      working = false;
    }
    wanResult = undefined;
    notify("");
    showLogin();
  } catch (error) {
    notify(error.message, "error");
  }
});
byId("login-form").addEventListener("submit", async event => {
  event.preventDefault();
  const formNode = event.currentTarget;
  const values = new FormData(formNode);
  const send = formNode.querySelector("button");
  const feedback = byId("login-error");
  send.disabled = true;
  feedback.hidden = true;
  try {
    await api("login", "POST", {username: values.get("username"), password: values.get("password")});
    byId("password").value = "";
    await start();
  } catch (error) {
    feedback.textContent = error.message;
    feedback.hidden = false;
  } finally {
    send.disabled = false;
  }
});
setInterval(refreshDNS, 5000);
start().catch(error => { byId("startup").textContent = error.message; });
