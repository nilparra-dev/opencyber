import { useKeyboard } from "@opentui/solid"
import { type ScrollBoxRenderable } from "@opentui/core"
import { createEffect, createMemo, createSignal, Match, onMount, Show, Switch } from "solid-js"
import { useConfig } from "../config"
import { Keymap } from "../context/keymap"
import { useRuntimeStatus } from "../context/runtime-status"
import { useTheme } from "../context/theme"
import { getScrollAcceleration } from "../util/scroll"
import { DialogButtons, DialogHeader, DialogLayout, useDialog } from "../ui/dialog"
import { Spinner } from "./spinner"

export function DialogRuntime() {
  const dialog = useDialog()
  const theme = useTheme().surface("dialog")
  const runtime = useRuntimeStatus()
  const config = useConfig().data
  const [active, setActive] = createSignal(0)
  let scroll: ScrollBoxRenderable | undefined

  dialog.setCentered(true)
  dialog.setSize("large")

  useKeyboard((event) => {
    if (event.name === "up") return scroll?.scrollBy(-1)
    if (event.name === "down") return scroll?.scrollBy(1)
    if (event.name === "pageup") return scroll?.scrollBy(-20)
    if (event.name === "pagedown") return scroll?.scrollBy(20)
    if (event.name === "home") return scroll?.scrollTo(0)
    if (event.name === "end" && scroll) return scroll.scrollTo(scroll.scrollHeight)
  })

  const state = () => runtime?.status()
  const busy = () => runtime?.busy()

  // The operator may have run `opencyber runtime setup` in another process since the Home notice loaded.
  onMount(() => {
    if (runtime) void runtime.refresh()
  })

  const buttons = createMemo(() => {
    if (busy() !== undefined) return []
    if (state()?.state === "ready")
      return [
        { label: "Check", run: () => runtime?.check() },
        { label: "Close", run: () => dialog.clear() },
      ]
    if (!runtime) return [{ label: "Close", run: () => dialog.clear() }]
    return [
      { label: "Set up", run: () => runtime.setup() },
      { label: "Close", run: () => dialog.clear() },
    ]
  })

  createEffect(() => setActive(0))

  const move = (step: number) => {
    const count = buttons().length
    if (count) setActive((value) => (value + step + count) % count)
  }

  Keymap.createLayer(() => ({
    mode: "modal",
    commands: [
      { bind: "return", title: "Confirm runtime action", group: "Dialog", run: () => void buttons()[active()]?.run() },
      { bind: "left", title: "Previous runtime action", group: "Dialog", run: () => move(-1) },
      { bind: "shift+tab", title: "Previous runtime action", group: "Dialog", run: () => move(-1) },
      { bind: "right", title: "Next runtime action", group: "Dialog", run: () => move(1) },
      { bind: "tab", title: "Next runtime action", group: "Dialog", run: () => move(1) },
    ],
  }))

  return (
    <DialogLayout
      header={<DialogHeader title="Assessment runtime" description="No Docker Desktop required" />}
      buttons={
        buttons().length ? (
          <DialogButtons
            buttons={buttons().map((button) => ({ label: button.label, run: () => void button.run() }))}
            active={active()}
            onActive={setActive}
          />
        ) : undefined
      }
    >
      <scrollbox
        ref={(value: ScrollBoxRenderable) => (scroll = value)}
        maxHeight={22}
        contentOptions={{ minHeight: 0 }}
        scrollbarOptions={{ visible: false }}
        scrollAcceleration={getScrollAcceleration(config)}
      >
        <Switch>
        <Match when={busy() === "checking"}>
          <Spinner shimmer={theme.text.base}>Checking the runtime…</Spinner>
        </Match>
        <Match when={busy() === "setting_up"}>
          <Spinner shimmer={theme.text.base}>
            {runtime?.progress()?.message ?? "Installing the assessment runtime…"}
            {runtime?.progress()?.percent === undefined ? "" : ` ${runtime?.progress()?.percent}%`}
          </Spinner>
        </Match>
        <Match when={busy() === "doctor"}>
          <Spinner shimmer={theme.text.base}>Checking the configured engine…</Spinner>
        </Match>
        <Match when={runtime?.error()}>
          <text fg={theme.text.feedback.error.base} wrapMode="word">
            {runtime?.error()}
          </text>
        </Match>
        <Match when={runtime?.doctor()}>
          <text fg={theme.text.base} wrapMode="word">
            {runtime?.doctor()}
          </text>
        </Match>
        <Match when={state()?.state === "ready"}>
          <box gap={1}>
            <text fg={theme.text.base}>
              <b>{state()?.managed ? "Managed runtime" : "Legacy runtime (unmanaged)"}</b>
            </text>
            <text fg={theme.text.muted}>Backend: {state()?.backend}</text>
            <text fg={theme.text.muted}>Image: {state()?.image}</text>
            <text fg={theme.text.muted}>Config: {state()?.path}</text>
            <text fg={theme.text.muted}>
              The tools are ready. Check verifies the engine and the recorded image.
            </text>
          </box>
        </Match>
        <Match when={state()?.state === "legacy"}>
          <box gap={1}>
            <text fg={theme.text.base}>
              <b>Legacy Docker runtime</b>
            </text>
            <text fg={theme.text.muted}>Backend: {state()?.backend}</text>
            <text fg={theme.text.muted}>Image: {state()?.image}</text>
            <text fg={theme.text.muted}>Config: {state()?.path}</text>
            <text fg={theme.text.feedback.warning.base} wrapMode="word">
              This configuration has no digest or signature record and still depends on Docker.
            </text>
            <text fg={theme.text.muted} wrapMode="word">
              Set up replaces it with the managed runtime on this platform.
            </text>
          </box>
        </Match>
        <Match when={state()?.state === "invalid"}>
          <box gap={1}>
            <text fg={theme.text.feedback.error.base} wrapMode="word">
              {state()?.message}
            </text>
            <text fg={theme.text.muted} wrapMode="word">
              Fix or remove {state()?.path}, or run Set up to install a fresh runtime.
            </text>
          </box>
        </Match>
        <Match when={state()?.state === "missing"}>
          <box gap={1}>
            <text fg={theme.text.base} wrapMode="word">
              The assessment runtime is not installed.
            </text>
            <text fg={theme.text.muted} wrapMode="word">
              Set up installs and verifies a managed runtime without asking you to install or start Docker. On
              Windows it uses WSL2; on Linux it uses rootless Podman. The first setup downloads a few hundred
              megabytes and can take a few minutes.
            </text>
          </box>
        </Match>
        <Match when={!state()}>
          <text fg={theme.text.muted}>Runtime information is unavailable in this client.</text>
        </Match>
        </Switch>
      </scrollbox>
      <Show when={runtime?.doctor() || runtime?.error()}>
        <text fg={theme.text.muted}>↑/↓ scroll · esc close</text>
      </Show>
    </DialogLayout>
  )
}
