import { createSignal, For, Show, onMount, onCleanup } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Line = { line: string; kind: string };

export default function App() {
  const [input, setInput] = createSignal("test_traffic.pcap");
  const [iface, setIface] = createSignal("");
  const [timer, setTimer] = createSignal(10);
  const [passiveArp, setPassiveArp] = createSignal(false);
  const [searchVlan, setSearchVlan] = createSignal(false);
  const [summary, setSummary] = createSignal(true);
  const [filter, setFilter] = createSignal("");
  const [json, setJson] = createSignal("");
  const [running, setRunning] = createSignal(false);
  const [status, setStatus] = createSignal("idle");
  const [lines, setLines] = createSignal<Line[]>([]);
  const [exportPath, setExportPath] = createSignal("");

  let unlisten: (() => void) | undefined;
  onMount(async () => {
    const u1 = await listen<Line>("job-line", (e) => setLines((l) => [...l, e.payload]));
    const u2 = await listen<string>("job-status", (e) => setStatus(e.payload));
    const u3 = await listen<string>("job-finished", (e) => {
      setRunning(false);
      setStatus(e.payload ? "error: " + e.payload : "finished");
    });
    unlisten = () => { u1(); u2(); u3(); };
  });
  onCleanup(() => unlisten?.());

  async function start() {
    setLines([]);
    setExportPath("");
    setRunning(true);
    setStatus("starting...");
    try {
      await invoke("start_job", {
        cfg: {
          input: input(),
          iface: iface(),
          timer: timer(),
          passiveArp: passiveArp(),
          searchVlan: searchVlan(),
          summary: summary(),
          filter: filter(),
          json: json(),
        },
      });
    } catch (e) {
      setRunning(false);
      setStatus("error: " + String(e));
    }
  }

  async function stop() {
    await invoke("stop_job");
    setStatus("stopping...");
  }

  async function exportLog() {
    const text = lines().map((l) => l.line).join("\n");
    const path = await invoke<string>("export_log", { text });
    setExportPath(path);
  }

  return (
    <main>
      <header>
        <h1>WireHound</h1>
        <p class="sub">network security sniffer</p>
      </header>

      <section class="card">
        <label>Input capture (cold mode)
          <input value={input()} onInput={(e) => setInput(e.currentTarget.value)}
            autocapitalize="off" autocorrect="off" spellcheck={false} />
        </label>
        <label>Interface (hot mode, overrides input)
          <input value={iface()} onInput={(e) => setIface(e.currentTarget.value)}
            placeholder="eth0 / wlan0" autocapitalize="off" spellcheck={false} />
        </label>
        <div class="row">
          <label>Timer (s)
            <input type="number" min="0" value={timer()} onInput={(e) => setTimer(+e.currentTarget.value || 0)} />
          </label>
          <label>Filter
            <input value={filter()} onInput={(e) => setFilter(e.currentTarget.value)} />
          </label>
        </div>
        <label>JSON output path (optional)
          <input value={json()} onInput={(e) => setJson(e.currentTarget.value)}
            autocapitalize="off" spellcheck={false} />
        </label>

        <div class="row checks">
          <label><input type="checkbox" checked={passiveArp()} onChange={(e) => setPassiveArp(e.currentTarget.checked)} /> passive-arp</label>
          <label><input type="checkbox" checked={searchVlan()} onChange={(e) => setSearchVlan(e.currentTarget.checked)} /> search-vlan</label>
          <label><input type="checkbox" checked={summary()} onChange={(e) => setSummary(e.currentTarget.checked)} /> summary</label>
        </div>

        <div class="row">
          <button class="primary" disabled={running() || (!input() && !iface())} onClick={start}>Start</button>
          <button disabled={!running()} onClick={stop}>Stop</button>
        </div>
        <p class="status">status: {status()}</p>
      </section>

      <section class="card">
        <div class="row between">
          <h2>Output ({lines().length})</h2>
          <button disabled={lines().length === 0} onClick={exportLog}>Export</button>
        </div>
        <Show when={exportPath()}><p class="path">{exportPath()}</p></Show>
        <Show when={lines().length > 0} fallback={<p class="empty">Nothing yet.</p>}>
          <pre class="log">
            <For each={lines()}>{(l) => <span class={l.kind === "err" ? "err" : ""}>{l.line}{"\n"}</span>}</For>
          </pre>
        </Show>
      </section>

      <footer>Authorized testing only. Passive capture.</footer>
    </main>
  );
}
