# PacketSentry UI/UX Overhaul — Stark Industries Cyber-Industrial Redesign

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Refactor PacketSentry's frontend presentation layer from a soft SaaS aesthetic to a Stark Industries Neo-Brutalist cyber-industrial design with zero changes to state, hooks, API, or virtualization logic.

**Architecture:** Tokens-first approach — Tailwind config + global CSS land in Task 1 so every subsequent component can reference named classes. Each component task is independent and self-contained. `PacketStream.tsx` virtualization props are strictly untouched.

**Tech Stack:** React 18, TypeScript, Tailwind CSS (custom tokens), Vite, react-window (preserved)

---

## Files Modified

| File | Change |
|------|--------|
| `packetsentry-web/frontend/tailwind.config.js` | Add `industrial`, `pixel.green` colors + `brutalist` shadow |
| `packetsentry-web/frontend/src/index.css` | CRT scanlines, blink cursor, fader slider, body bg |
| `packetsentry-web/frontend/src/App.tsx` | Canvas bg color + Stark Industries footer |
| `packetsentry-web/frontend/src/components/TopNav.tsx` | Terminal tabs, Stark co-brand, pixel-green active state |
| `packetsentry-web/frontend/src/components/StatCards.tsx` | Brutalist black-border cards, hard shadows, black icon containers |
| `packetsentry-web/frontend/src/screens/LiveCapture.tsx` | Custom dropdown, terminal BPF prompt, protocol toggles, brutalist buttons |
| `packetsentry-web/frontend/src/components/PacketStream.tsx` | CRT wrapper, pixel-green flag badges (virtualization untouched) |
| `packetsentry-web/frontend/src/screens/Settings.tsx` | Hardware panels, fader sliders, brutalist inputs |
| `packetsentry-web/frontend/src/screens/Overview.tsx` | Brutalist panel wrappers, section headers |
| `packetsentry-web/frontend/src/components/AlertFeed.tsx` | Terminal cursor empty state, brutalist rows, fast transitions |

---

## Task 1: Design Tokens — Tailwind Config + Global CSS

**Files:**
- Modify: `packetsentry-web/frontend/tailwind.config.js`
- Modify: `packetsentry-web/frontend/src/index.css`

- [ ] **Step 1: Update tailwind.config.js**

Replace the entire file:

```javascript
/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        industrial: { canvas: "#C0C0C0", steel: "#E4E4E7" },
        pixel: { green: "#00FF41" },
      },
      boxShadow: {
        brutalist: "4px 4px 0px 0px rgba(0,0,0,1)",
      },
    },
  },
  plugins: [],
};
```

- [ ] **Step 2: Update src/index.css**

Replace the entire file:

```css
@tailwind base;
@tailwind components;
@tailwind utilities;

body {
  font-family: 'Space Grotesk', 'Inter', system-ui, sans-serif;
  background-color: #C0C0C0;
}

.font-mono-ip {
  font-family: 'JetBrains Mono', 'Courier New', monospace;
  font-size: 11px;
}

/* CRT scanline overlay — apply to packet stream container */
.crt-scanlines {
  position: relative;
  overflow: hidden;
}
.crt-scanlines::after {
  content: " ";
  display: block;
  position: absolute;
  top: 0;
  left: 0;
  bottom: 0;
  right: 0;
  background: linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.2) 50%);
  background-size: 100% 4px;
  pointer-events: none;
  z-index: 10;
}

/* Terminal blinking cursor — apply to empty-state elements */
.terminal-cursor::after {
  content: " _";
  animation: blink 1s step-start infinite;
}

@keyframes blink {
  50% {
    opacity: 0;
  }
}

/* Flat analog fader slider — apply to range inputs in Settings */
.fader-input {
  -webkit-appearance: none;
  appearance: none;
  height: 4px;
  background: #000;
  outline: none;
  cursor: pointer;
  border-radius: 0;
}
.fader-input::-webkit-slider-thumb {
  -webkit-appearance: none;
  appearance: none;
  width: 12px;
  height: 20px;
  background: #000;
  cursor: pointer;
  border: 2px solid #000;
  border-radius: 0;
}
.fader-input::-webkit-slider-thumb:hover {
  background: #00FF41;
}
.fader-input::-moz-range-thumb {
  width: 12px;
  height: 20px;
  background: #000;
  cursor: pointer;
  border: 2px solid #000;
  border-radius: 0;
}
```

- [ ] **Step 3: Verify TypeScript build passes**

```bash
cd packetsentry-web/frontend && npx tsc --noEmit
```

Expected: no errors

- [ ] **Step 4: Commit**

```bash
git add packetsentry-web/frontend/tailwind.config.js packetsentry-web/frontend/src/index.css
git commit -m "feat(web): add brutalist design tokens — industrial palette, hard shadow, CRT + fader CSS"
```

---

## Task 2: App Shell — Canvas + Stark Footer

**Files:**
- Modify: `packetsentry-web/frontend/src/App.tsx`

- [ ] **Step 1: Replace App.tsx**

```tsx
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { TopNav } from "./components/TopNav";
import { Overview } from "./screens/Overview";
import { LiveCapture } from "./screens/LiveCapture";
import { AlertDetail } from "./screens/AlertDetail";
import { Settings } from "./screens/Settings";
import { useUIStore } from "./store/uiStore";
import { useWebSocket } from "./hooks/useWebSocket";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      refetchOnWindowFocus: true,
    },
  },
});

function AppContent() {
  useWebSocket();
  const activeScreen = useUIStore((s) => s.activeScreen);

  return (
    <div className="flex flex-col h-screen overflow-hidden bg-[#C0C0C0]">
      <TopNav />
      {activeScreen === "overview" && <Overview />}
      {activeScreen === "live" && <LiveCapture />}
      {activeScreen === "alerts" && <AlertDetail />}
      {activeScreen === "settings" && <Settings />}
      <footer className="h-6 border-t-2 border-black bg-white flex items-center justify-between px-4 text-[9px] text-gray-400 select-none shrink-0 font-medium tracking-wide">
        <div>SYSTEM STATUS: SECURE // SENTRY CORE ONLINE</div>
        <div className="flex items-center gap-1.5">
          <span className="font-bold text-[8.5px] text-gray-500 tracking-wider">STARK INDUSTRIES</span>
          <span className="text-gray-300">|</span>
          <span className="italic tracking-widest text-[8px]">CHANGING THE WORLD FOR A BETTER FUTURE</span>
        </div>
      </footer>
    </div>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AppContent />
    </QueryClientProvider>
  );
}
```

- [ ] **Step 2: Verify build**

```bash
cd packetsentry-web/frontend && npx tsc --noEmit
```

Expected: no errors

- [ ] **Step 3: Commit**

```bash
git add packetsentry-web/frontend/src/App.tsx
git commit -m "feat(web): brutalist app shell — zinc-200 canvas, Stark Industries footer"
```

---

## Task 3: TopNav — Terminal Tabs + Stark Co-Brand

**Files:**
- Modify: `packetsentry-web/frontend/src/components/TopNav.tsx`

- [ ] **Step 1: Replace TopNav.tsx**

```tsx
import React from "react";
import { useCaptureStore } from "../store/captureStore";
import { useUIStore, type Screen } from "../store/uiStore";
import { PixelShield, PixelConsole, PixelAlert, PixelSettings } from "./PixelIcons";

const TABS: { id: Screen; label: string; icon: React.ComponentType<any> }[] = [
  { id: "overview", label: "Overview", icon: PixelShield },
  { id: "live", label: "Live Capture", icon: PixelConsole },
  { id: "alerts", label: "Alerts", icon: PixelAlert },
  { id: "settings", label: "Settings", icon: PixelSettings },
];

export function TopNav() {
  const { activeScreen, setScreen } = useUIStore();
  const running = useCaptureStore((s) => s.running);

  return (
    <header className="h-11 border-b-2 border-black bg-white flex items-center justify-between px-4 shrink-0">
      <div className="flex items-center gap-2">
        <PixelShield size={18} className="text-gray-900" />
        <div className="flex flex-col leading-none">
          <span className="font-bold text-sm tracking-wide">PacketSentry</span>
          <span className="text-[7.5px] font-bold text-gray-400 tracking-widest uppercase mt-0.5">
            STARK INDUSTRIES
          </span>
        </div>
      </div>

      <nav className="flex items-center gap-1">
        {TABS.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeScreen === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setScreen(tab.id)}
              className={[
                "px-3 py-1 text-xs font-bold rounded-none transition-colors duration-100 flex items-center gap-1.5 uppercase tracking-wide border-2",
                isActive
                  ? "bg-black text-[#00FF41] border-black"
                  : "bg-transparent text-gray-600 border-transparent hover:border-black hover:text-black hover:bg-white",
              ].join(" ")}
            >
              <Icon size={14} className={isActive ? "text-[#00FF41]" : "text-gray-400"} />
              {tab.label}
            </button>
          );
        })}
      </nav>

      <div className="flex items-center gap-1.5 text-xs font-mono font-bold">
        <span
          className={[
            "inline-block w-2 h-2 rounded-full",
            running ? "bg-[#00FF41] animate-pulse" : "bg-gray-400",
          ].join(" ")}
        />
        <span className={running ? "text-[#00FF41]" : "text-gray-500"}>
          {running ? "LIVE" : "idle"}
        </span>
      </div>
    </header>
  );
}
```

- [ ] **Step 2: Verify build**

```bash
cd packetsentry-web/frontend && npx tsc --noEmit
```

Expected: no errors

- [ ] **Step 3: Commit**

```bash
git add packetsentry-web/frontend/src/components/TopNav.tsx
git commit -m "feat(web): brutalist TopNav — terminal tabs, pixel-green active state, Stark co-brand"
```

---

## Task 4: StatCards — Brutalist Metric Blocks

**Files:**
- Modify: `packetsentry-web/frontend/src/components/StatCards.tsx`

- [ ] **Step 1: Replace StatCards.tsx**

```tsx
import React from "react";
import { useCaptureStore } from "../store/captureStore";
import { useAlertStore } from "../store/alertStore";
import { PixelShield, PixelAlert, PixelPulse, PixelBranch } from "./PixelIcons";

function Card({
  label,
  value,
  sub,
  accent,
  icon: Icon,
}: {
  label: string;
  value: string | number;
  sub?: string;
  accent?: "red" | "amber" | "green";
  icon?: React.ComponentType<any>;
}) {
  const valCls =
    accent === "red"
      ? "text-red-600"
      : accent === "amber"
      ? "text-amber-500"
      : accent === "green"
      ? "text-green-600"
      : "text-gray-900";

  return (
    <div className="bg-white rounded-none border-2 border-black px-4 py-3 flex items-center justify-between shadow-brutalist">
      <div>
        <div className="text-xs text-gray-500 uppercase tracking-wide font-bold">{label}</div>
        <div className={`text-3xl font-black mt-0.5 ${valCls}`}>{value}</div>
        {sub && <div className="text-xs text-gray-400 mt-0.5 font-mono">{sub}</div>}
      </div>
      {Icon && (
        <div className="p-2 bg-black rounded-none shrink-0">
          <Icon size={24} className="text-white" />
        </div>
      )}
    </div>
  );
}

export function StatCards() {
  const stats = useCaptureStore((s) => s.stats);
  const alerts = useAlertStore((s) => s.alerts);

  const critCount = alerts.filter((a) => a.severity === "CRITICAL").length;
  const confPercent = Math.round(stats.ensemble_conf * 100);
  const confAccent =
    stats.ensemble_conf >= 0.8
      ? "red"
      : stats.ensemble_conf >= 0.5
      ? "amber"
      : "green";

  return (
    <div className="grid grid-cols-4 gap-3 p-3">
      <Card
        label="Packets / min"
        value={(stats.pps * 60).toLocaleString()}
        sub={`${stats.pps} pps`}
        accent={stats.pps > 5000 ? "red" : "green"}
        icon={PixelPulse}
      />
      <Card
        label="Active Alerts"
        value={stats.active_alerts}
        sub={critCount > 0 ? `${critCount} critical` : "none critical"}
        accent={stats.active_alerts > 0 ? "red" : "green"}
        icon={PixelAlert}
      />
      <Card
        label="Ensemble Confidence"
        value={`${confPercent}%`}
        sub={stats.ensemble_conf >= 0.5 ? "above threshold" : "below threshold"}
        accent={confAccent}
        icon={PixelShield}
      />
      <Card
        label="Flows Tracked"
        value={stats.flows.toLocaleString()}
        sub="60s window"
        accent="green"
        icon={PixelBranch}
      />
    </div>
  );
}
```

- [ ] **Step 2: Verify build**

```bash
cd packetsentry-web/frontend && npx tsc --noEmit
```

Expected: no errors

- [ ] **Step 3: Commit**

```bash
git add packetsentry-web/frontend/src/components/StatCards.tsx
git commit -m "feat(web): brutalist StatCards — black borders, hard shadow, 3xl font-black values"
```

---

## Task 5: LiveCapture — Terminal Prompt + Custom Dropdown

**Files:**
- Modify: `packetsentry-web/frontend/src/screens/LiveCapture.tsx`

> **Note:** Adds `dropdownOpen` UI-only state. All store bindings and `handleStart`/`handleStop` are untouched.

- [ ] **Step 1: Replace LiveCapture.tsx**

```tsx
import { useState } from "react";
import { Play, Square } from "lucide-react";
import { useCaptureStore } from "../store/captureStore";
import { PacketStream } from "../components/PacketStream";
import { PolarRadar } from "../components/PolarRadar";
import { ThroughputChart } from "../components/ThroughputChart";
import { useAlertStore } from "../store/alertStore";
import { api } from "../api/client";

const INTERFACES = ["eth0", "eth1", "wlan0", "lo"];
const PROTO_FILTERS = ["TCP", "UDP", "DNS", "HTTP"];

export function LiveCapture() {
  const { running, setRunning, interface: iface, setInterface, bpfFilter, setBpfFilter } =
    useCaptureStore();
  const [activeProtos, setActiveProtos] = useState<Set<string>>(new Set());
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const selectedAlert = useAlertStore((s) => s.selectedAlert);
  const stats = useCaptureStore((s) => s.stats);

  const toggleProto = (p: string) => {
    setActiveProtos((prev) => {
      const next = new Set(prev);
      next.has(p) ? next.delete(p) : next.add(p);
      return next;
    });
  };

  const handleStart = async () => {
    try {
      await api.startCapture(iface, bpfFilter);
      setRunning(true);
    } catch (e) {
      console.error("Start capture failed:", e);
    }
  };

  const handleStop = async () => {
    try {
      await api.stopCapture();
      setRunning(false);
    } catch (e) {
      console.error("Stop capture failed:", e);
    }
  };

  return (
    <div className="flex flex-col flex-1 overflow-hidden p-3 gap-3">
      {/* Toolbar */}
      <div className="bg-white border-2 border-black p-3 flex items-center gap-3 flex-wrap">
        {/* Custom interface dropdown */}
        <div className="relative">
          <button
            className="text-xs border-2 border-black px-2 py-1.5 bg-white font-mono flex items-center gap-1 hover:bg-black hover:text-white transition-colors duration-100 disabled:opacity-50"
            onClick={() => !running && setDropdownOpen((o) => !o)}
            disabled={running}
          >
            {iface} <span className="text-[10px]">▼</span>
          </button>
          {dropdownOpen && (
            <div className="absolute top-full left-0 z-50 border-2 border-black bg-white shadow-brutalist">
              {INTERFACES.map((i) => (
                <div
                  key={i}
                  onClick={() => {
                    setInterface(i);
                    setDropdownOpen(false);
                  }}
                  className="px-3 py-1.5 text-xs font-mono cursor-pointer hover:bg-black hover:text-white"
                >
                  {i}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Protocol filter toggles */}
        <div className="flex gap-1">
          {PROTO_FILTERS.map((p) => (
            <button
              key={p}
              onClick={() => toggleProto(p)}
              className={`px-2 py-1 text-[10px] rounded-none font-bold uppercase tracking-wide border-2 transition-colors duration-100 ${
                activeProtos.has(p)
                  ? "bg-black text-[#00FF41] border-black"
                  : "bg-white text-gray-700 border-black hover:bg-black hover:text-white"
              }`}
            >
              {p}
            </button>
          ))}
        </div>

        {/* Terminal BPF prompt */}
        <div className="flex-1 min-w-32 flex items-center border-2 border-black bg-black px-2 py-1.5">
          <span className="text-[#00FF41] font-mono text-xs shrink-0 mr-1 select-none">
            root@packetsentry:~$
          </span>
          <input
            className="flex-1 bg-transparent text-[#00FF41] font-mono text-xs outline-none placeholder-gray-600"
            placeholder="port 80 or port 443"
            value={bpfFilter}
            onChange={(e) => setBpfFilter(e.target.value)}
            disabled={running}
          />
        </div>

        {!running ? (
          <button
            onClick={handleStart}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-black text-[#00FF41] border-2 border-black rounded-none font-bold uppercase tracking-wide text-xs hover:bg-[#00FF41] hover:text-black transition-colors duration-100"
          >
            <Play size={12} /> Start
          </button>
        ) : (
          <button
            onClick={handleStop}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-white text-red-600 border-2 border-red-600 rounded-none font-bold uppercase tracking-wide text-xs hover:bg-red-600 hover:text-white transition-colors duration-100"
          >
            <Square size={12} /> Stop
          </button>
        )}

        {running && (
          <span className="text-xs text-[#00FF41] font-mono font-bold">{stats.pps} pps</span>
        )}
      </div>

      {/* Main content */}
      <div className="flex flex-1 overflow-hidden gap-3">
        {/* Left: packet stream + throughput */}
        <div className="flex-1 flex flex-col gap-3 min-w-0">
          <PacketStream />
          <ThroughputChart />
        </div>
        {/* Right: polar radar */}
        <div className="w-64 bg-white border-2 border-black shadow-brutalist p-3 flex flex-col items-center">
          <div className="text-xs font-black text-gray-900 uppercase tracking-wide mb-2 self-start border-b-2 border-black w-full pb-1">
            Threat Radar
          </div>
          <PolarRadar scores={selectedAlert?.shap ?? {}} />
          <div className="text-[10px] text-gray-400 mt-2 text-center font-mono">
            7 detectors | updates every 2s
          </div>
        </div>
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Verify build**

```bash
cd packetsentry-web/frontend && npx tsc --noEmit
```

Expected: no errors

- [ ] **Step 3: Commit**

```bash
git add packetsentry-web/frontend/src/screens/LiveCapture.tsx
git commit -m "feat(web): brutalist LiveCapture — terminal BPF prompt, custom dropdown, pixel-green toggles"
```

---

## Task 6: PacketStream — CRT Overlay + Pixel-Green Flags

**Files:**
- Modify: `packetsentry-web/frontend/src/components/PacketStream.tsx`

> **CRITICAL:** `<List>` props `rowCount`, `rowHeight`, `rowComponent`, `rowProps`, `listRef`, `style` are **untouched**. Only class names and flag badge styling change.

- [ ] **Step 1: Replace PacketStream.tsx**

```tsx
import { useRef } from "react";
import { List } from "react-window";
import { useCaptureStore } from "../store/captureStore";

const ITEM_HEIGHT = 22;
const MAX_VISIBLE = 20;

interface RowDataProps {
  packets: any[];
}

function Row({ index, style, packets }: any) {
  const pkt = packets[index];
  if (!pkt) return null;
  const rowCls = pkt.flagged
    ? "text-red-500"
    : pkt.flow_score >= 0.5
    ? "text-amber-500"
    : "text-gray-400";

  return (
    <div
      style={style}
      className={`px-3 font-mono text-[11px] flex items-center gap-2 ${rowCls}`}
    >
      <span className="text-gray-500 w-16 shrink-0">
        {new Date(pkt.ts * 1000).toLocaleTimeString()}
      </span>
      <span className="w-32 truncate">{pkt.src}</span>
      <span className="text-gray-500">→</span>
      <span className="w-32 truncate">{pkt.dst}</span>
      <span className="w-10">{pkt.proto}</span>
      <span className="w-12 text-right">{pkt.length}B</span>
      {pkt.flags && (
        <span className="text-[10px] bg-[#00FF41] text-black font-bold px-1">
          {pkt.flags}
        </span>
      )}
    </div>
  );
}

export function PacketStream() {
  const packets = useCaptureStore((s) => s.packets);
  const listRef = useRef<any>(null);

  const height = Math.min(packets.length, MAX_VISIBLE) * ITEM_HEIGHT || ITEM_HEIGHT * 5;

  return (
    <div className="flex-1 min-h-0 bg-gray-900 border-2 border-black crt-scanlines p-2 overflow-hidden flex flex-col">
      <div className="flex items-center gap-2 px-3 py-1.5 border-b-2 border-gray-700 text-[10px] font-bold text-[#00FF41] uppercase tracking-wider shrink-0">
        <span className="w-16">Time</span>
        <span className="w-32">Source</span>
        <span className="w-32">Destination</span>
        <span className="w-10">Proto</span>
        <span className="w-12 text-right">Length</span>
        <span>Flags</span>
      </div>
      <div className="flex-1 overflow-hidden min-h-0 mt-2">
        <List<RowDataProps>
          style={{ height }}
          rowCount={packets.length}
          rowHeight={ITEM_HEIGHT}
          rowComponent={Row}
          rowProps={{ packets }}
          listRef={listRef}
        />
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Verify build**

```bash
cd packetsentry-web/frontend && npx tsc --noEmit
```

Expected: no errors

- [ ] **Step 3: Commit**

```bash
git add packetsentry-web/frontend/src/components/PacketStream.tsx
git commit -m "feat(web): PacketStream CRT scanline overlay, pixel-green flag badges, black border"
```

---

## Task 7: Settings — Hardware Control Panels + Fader Sliders

**Files:**
- Modify: `packetsentry-web/frontend/src/screens/Settings.tsx`

- [ ] **Step 1: Replace Settings.tsx**

```tsx
import { useState } from "react";

const MODEL_LABELS: Record<string, string> = {
  aho_corasick: "Aho-Corasick",
  xgboost: "XGBoost (SHAP)",
  gnn_detector: "GNN (GraphSAGE)",
  transformer_ae: "Transformer AE",
  isolation_forest: "Isolation Forest",
  zscore: "Z-Score",
  random_forest: "Random Forest",
};

const DEFAULT_WEIGHTS: Record<string, number> = {
  aho_corasick: 0.20,
  xgboost: 0.22,
  gnn_detector: 0.15,
  transformer_ae: 0.15,
  isolation_forest: 0.12,
  zscore: 0.08,
  random_forest: 0.08,
};

export function Settings() {
  const [weights, setWeights] = useState({ ...DEFAULT_WEIGHTS });
  const [threshold, setThreshold] = useState(0.50);
  const [critCutoff, setCritCutoff] = useState(0.80);
  const [highCutoff, setHighCutoff] = useState(0.60);
  const [iface, setIface] = useState("eth0");
  const [bpf, setBpf] = useState("");
  const [saved, setSaved] = useState(false);

  const total = Object.values(weights).reduce((s, v) => s + v, 0);

  const normalize = () => {
    const t = total || 1;
    setWeights((prev) =>
      Object.fromEntries(
        Object.entries(prev).map(([k, v]) => [k, +(v / t).toFixed(3)])
      )
    );
  };

  const handleSave = async () => {
    try {
      await fetch("http://localhost:8000/api/settings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ weights, threshold, iface, bpf_filter: bpf }),
      });
    } catch {
      // offline — save locally only
    }
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  return (
    <div className="flex-1 overflow-y-auto p-4 bg-[#C0C0C0]">
      <div className="max-w-2xl space-y-6">

        {/* Capture control panel */}
        <section className="bg-white border-2 border-black shadow-brutalist p-4">
          <h3 className="text-sm font-black text-gray-900 uppercase tracking-wide mb-3 border-b-2 border-black pb-2">
            Capture
          </h3>
          <div className="space-y-3">
            <div className="flex items-center gap-3">
              <label className="text-xs text-gray-600 w-32 font-bold uppercase tracking-wide">
                Default interface
              </label>
              <input
                className="flex-1 text-xs border-2 border-black rounded-none px-2 py-1.5 font-mono focus:border-[#00FF41] focus:outline-none bg-white"
                value={iface}
                onChange={(e) => setIface(e.target.value)}
              />
            </div>
            <div className="flex items-center gap-3">
              <label className="text-xs text-gray-600 w-32 font-bold uppercase tracking-wide">
                BPF filter
              </label>
              <input
                className="flex-1 text-xs border-2 border-black rounded-none px-2 py-1.5 font-mono focus:border-[#00FF41] focus:outline-none bg-white"
                placeholder="port 80 or port 443"
                value={bpf}
                onChange={(e) => setBpf(e.target.value)}
              />
            </div>
          </div>
        </section>

        {/* Ensemble weights control panel */}
        <section className="bg-white border-2 border-black shadow-brutalist p-4">
          <div className="flex justify-between items-center mb-3 border-b-2 border-black pb-2">
            <h3 className="text-sm font-black text-gray-900 uppercase tracking-wide">
              Ensemble Weights
            </h3>
            <div className="flex items-center gap-2">
              <span
                className={`text-xs font-mono font-bold ${
                  Math.abs(total - 1) > 0.01 ? "text-amber-500" : "text-[#00FF41]"
                }`}
              >
                Total: {total.toFixed(3)}
              </span>
              <button
                onClick={normalize}
                className="text-xs px-2 py-1 border-2 border-black rounded-none hover:bg-black hover:text-white font-bold uppercase tracking-wide transition-colors duration-100"
              >
                Normalize
              </button>
            </div>
          </div>
          <div className="space-y-2">
            {Object.entries(weights).map(([key, val]) => (
              <div key={key} className="flex items-center gap-3">
                <label className="text-xs text-gray-600 w-36 truncate font-mono">
                  {MODEL_LABELS[key]}
                </label>
                <input
                  type="range"
                  min={0.01}
                  max={0.5}
                  step={0.01}
                  value={val}
                  onChange={(e) =>
                    setWeights((prev) => ({ ...prev, [key]: +e.target.value }))
                  }
                  className="flex-1 fader-input"
                />
                <span className="text-xs font-mono font-bold text-gray-900 w-10 text-right">
                  {val.toFixed(2)}
                </span>
              </div>
            ))}
          </div>
        </section>

        {/* Alert thresholds control panel */}
        <section className="bg-white border-2 border-black shadow-brutalist p-4">
          <h3 className="text-sm font-black text-gray-900 uppercase tracking-wide mb-3 border-b-2 border-black pb-2">
            Alert Thresholds
          </h3>
          {[
            { label: "Alert fire threshold", value: threshold, set: setThreshold },
            { label: "CRITICAL cutoff", value: critCutoff, set: setCritCutoff },
            { label: "HIGH cutoff", value: highCutoff, set: setHighCutoff },
          ].map(({ label, value, set }) => (
            <div key={label} className="flex items-center gap-3 mb-2">
              <label className="text-xs text-gray-600 w-36 font-mono">{label}</label>
              <input
                type="range"
                min={0.1}
                max={0.99}
                step={0.01}
                value={value}
                onChange={(e) => set(+e.target.value)}
                className="flex-1 fader-input"
              />
              <span className="text-xs font-mono font-bold text-gray-900 w-10 text-right">
                {value.toFixed(2)}
              </span>
            </div>
          ))}
        </section>

        <button
          onClick={handleSave}
          className={`px-4 py-2 rounded-none border-2 text-sm font-black uppercase tracking-wide transition-colors duration-100 ${
            saved
              ? "bg-[#00FF41] text-black border-black"
              : "bg-black text-[#00FF41] border-black hover:bg-[#00FF41] hover:text-black"
          }`}
        >
          {saved ? "SAVED!" : "Save Settings"}
        </button>
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Verify build**

```bash
cd packetsentry-web/frontend && npx tsc --noEmit
```

Expected: no errors

- [ ] **Step 3: Commit**

```bash
git add packetsentry-web/frontend/src/screens/Settings.tsx
git commit -m "feat(web): brutalist Settings — hardware panels, fader sliders, pixel-green focus + save states"
```

---

## Task 8: Overview — Brutalist Panel Wrappers

**Files:**
- Modify: `packetsentry-web/frontend/src/screens/Overview.tsx`

- [ ] **Step 1: Replace Overview.tsx**

```tsx
import { StatCards } from "../components/StatCards";
import { FlowTable } from "../components/FlowTable";
import { EnsemblePanel } from "../components/EnsemblePanel";
import { AlertFeed } from "../components/AlertFeed";
import { ThroughputChart } from "../components/ThroughputChart";
import { useAlertStore } from "../store/alertStore";

export function Overview() {
  const selectedAlert = useAlertStore((s) => s.selectedAlert);

  return (
    <div className="flex flex-col flex-1 overflow-hidden">
      <StatCards />
      <div className="px-3 pb-1">
        <ThroughputChart />
      </div>
      <div className="flex flex-1 overflow-hidden gap-3 px-3 pb-3">
        {/* Left: flow table + ensemble */}
        <div className="flex-1 flex flex-col gap-3 overflow-hidden min-w-0">
          <div className="bg-white border-2 border-black shadow-brutalist flex-1 overflow-hidden">
            <div className="px-3 py-2 border-b-2 border-black text-xs font-black text-gray-900 uppercase tracking-wide">
              Active Flows
            </div>
            <div className="overflow-auto flex-1">
              <FlowTable />
            </div>
          </div>
          <EnsemblePanel scores={selectedAlert?.shap ? undefined : undefined} />
        </div>
        {/* Right: alert feed */}
        <div className="w-72 bg-white border-2 border-black shadow-brutalist overflow-hidden">
          <AlertFeed />
        </div>
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Verify build**

```bash
cd packetsentry-web/frontend && npx tsc --noEmit
```

Expected: no errors

- [ ] **Step 3: Commit**

```bash
git add packetsentry-web/frontend/src/screens/Overview.tsx
git commit -m "feat(web): brutalist Overview — black border panels, font-black section headers"
```

---

## Task 9: AlertFeed — Terminal Cursor + Brutalist Rows

**Files:**
- Modify: `packetsentry-web/frontend/src/components/AlertFeed.tsx`

- [ ] **Step 1: Replace AlertFeed.tsx**

```tsx
import { useAlertStore, type AlertEvent } from "../store/alertStore";
import { useUIStore } from "../store/uiStore";

const SEV_CLS: Record<string, string> = {
  CRITICAL: "border-l-red-500 bg-red-50",
  HIGH: "border-l-amber-500 bg-amber-50",
  MED: "border-l-blue-500 bg-blue-50",
  LOW: "border-l-gray-300 bg-white",
};

const BADGE_CLS: Record<string, string> = {
  CRITICAL: "bg-red-600 text-white",
  HIGH: "bg-amber-500 text-black",
  MED: "bg-blue-600 text-white",
  LOW: "bg-gray-200 text-gray-700",
};

function AlertRow({ alert }: { alert: AlertEvent }) {
  const { setSelectedAlert } = useAlertStore();
  const { setScreen } = useUIStore();

  const topShap = Object.entries(alert.shap)
    .sort(([, a], [, b]) => Math.abs(b) - Math.abs(a))
    .slice(0, 3)
    .map(([k, v]) => `${k} ${v > 0 ? "+" : ""}${v.toFixed(2)}`)
    .join(" | ");

  return (
    <div
      className={`border-l-4 border-b-2 border-b-black px-3 py-2 cursor-pointer hover:bg-black hover:text-white transition-colors duration-100 ${
        SEV_CLS[alert.severity] ?? "bg-white border-l-gray-300"
      }`}
      onClick={() => {
        setSelectedAlert(alert);
        setScreen("alerts");
      }}
    >
      <div className="flex justify-between items-start">
        <div className="flex items-center gap-1.5">
          <span
            className={`text-[10px] px-1.5 py-0.5 rounded-none font-bold uppercase tracking-wide ${
              BADGE_CLS[alert.severity]
            }`}
          >
            {alert.severity}
          </span>
          <span className="text-xs font-bold text-gray-800">{alert.rule}</span>
        </div>
        <span className="text-[10px] text-gray-400 font-mono">
          {new Date(alert.ts * 1000).toLocaleTimeString()}
        </span>
      </div>
      <div className="text-[11px] font-mono text-gray-600 mt-0.5">
        {alert.src_ip} → {alert.dst_ip}:{alert.port}
      </div>
      <div className="text-[10px] text-gray-400 mt-0.5 font-mono">
        conf: <strong>{alert.confidence.toFixed(2)}</strong> | {alert.detectors.length}/7 models
      </div>
      {topShap && (
        <div className="text-[10px] text-gray-400 mt-0.5 italic">{topShap}</div>
      )}
    </div>
  );
}

export function AlertFeed() {
  const alerts = useAlertStore((s) => s.alerts);

  return (
    <div className="flex flex-col h-full">
      <div className="px-3 py-2 border-b-2 border-black bg-white">
        <span className="text-xs font-black text-gray-900 uppercase tracking-wide">
          Alert Feed
        </span>
        {alerts.length > 0 && (
          <span className="ml-2 text-[10px] bg-red-600 text-white px-1.5 py-0.5 rounded-none font-bold">
            {alerts.length}
          </span>
        )}
      </div>
      <div className="flex-1 overflow-y-auto">
        {alerts.length === 0 ? (
          <div className="p-6 text-center text-xs text-gray-500 font-mono terminal-cursor">
            &gt; Awaiting threats...
          </div>
        ) : (
          alerts.map((a) => <AlertRow key={a.id} alert={a} />)
        )}
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Verify build**

```bash
cd packetsentry-web/frontend && npx tsc --noEmit
```

Expected: no errors

- [ ] **Step 3: Commit**

```bash
git add packetsentry-web/frontend/src/components/AlertFeed.tsx
git commit -m "feat(web): brutalist AlertFeed — terminal cursor empty state, black borders, bold badges"
```

---

## Task 10: Final Verification

- [ ] **Step 1: Full TypeScript build**

```bash
cd packetsentry-web/frontend && npx tsc --noEmit
```

Expected: no errors

- [ ] **Step 2: Vite production build**

```bash
cd packetsentry-web/frontend && npm run build
```

Expected: build succeeds, no errors

- [ ] **Step 3: Visual checklist**

Start dev server: `cd packetsentry-web/frontend && npm run dev`

Open `http://localhost:5173` and verify:

- [ ] App canvas is `#C0C0C0` brushed-steel gray (not white/gray-50)
- [ ] Stark Industries footer visible at bottom of every screen
- [ ] TopNav: active tab has black bg + pixel-green text, "STARK INDUSTRIES" subtitle visible
- [ ] Overview: all cards have `border-2 border-black` hard shadow, no rounded corners
- [ ] Overview → "Active Flows" panel has black border + black section header
- [ ] AlertFeed empty state shows `> Awaiting threats... _` with blinking cursor
- [ ] Live Capture: toolbar has black border, BPF input shows `root@packetsentry:~$` prefix in green
- [ ] Live Capture: interface button opens custom dropdown (not `<select>`)
- [ ] Live Capture: protocol toggles invert to black/green when active
- [ ] PacketStream: dark terminal box with visible CRT scanline overlay
- [ ] PacketStream: column headers are pixel-green
- [ ] Settings: sections are white panels with `border-2 border-black` hard shadow
- [ ] Settings: range sliders have flat black knob (not browser default round thumb)
- [ ] Settings: Save button is black with pixel-green text

- [ ] **Step 4: Final commit**

```bash
git add packetsentry-web/frontend/
git commit -m "feat(web): complete Stark Industries cyber-industrial redesign — Neo-Brutalist UI overhaul"
```
