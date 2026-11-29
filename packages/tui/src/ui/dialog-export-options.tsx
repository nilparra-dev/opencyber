import { Keymap } from "../context/keymap"
import { useNewDesigns } from "../config"
import { useTheme } from "../context/theme"
import { DialogHeader, DialogLayout, type DialogContext } from "./dialog"
import { DialogSelect, DialogSelectChoice } from "./dialog-select"
import { createStore } from "solid-js/store"
import { createMemo, createSignal, For, Show } from "solid-js"
// fork: one privacy selection for JSON, Markdown and clipboard (F-023).
import { defaultExportProfile, nextExportProfile, type ExportProfile } from "../fork-cyber-export-options"

export type ExportFormat = "markdown" | "json"
export type ExportLocation = "project" | "temp"

export type DialogExportOptionsProps = {
  defaultThinking: boolean
  onConfirm?: (options: {
    action: "copy" | "export"
    format: ExportFormat
    location?: ExportLocation
    thinking: boolean
    tools: boolean
    sanitize: boolean
    profile: ExportProfile
  }) => void
  onCancel?: () => void
}

type Active = ExportFormat | "profile" | "thinking" | "tools" | "copy" | "export"

export function DialogExportOptions(props: DialogExportOptionsProps) {
  const newDesigns = useNewDesigns()
  return (
    <Show when={newDesigns()} fallback={<LegacyDialogExportOptions {...props} />}>
      <DialogExportOptionsList {...props} />
    </Show>
  )
}

type Row = "format" | "location" | "profile" | "thinking" | "tools"

/** Export options as a list of values, under the "new-designs" experiment: ↑/↓ moves, ←/→ or space changes. */
function DialogExportOptionsList(props: DialogExportOptionsProps) {
  const [store, setStore] = createStore({
    format: "markdown" as ExportFormat,
    location: "project" as ExportLocation,
    profile: defaultExportProfile,
    thinking: props.defaultThinking,
    tools: true,
  })
  const [selected, setSelected] = createSignal<Row>("format")

  const confirm = (action: "copy" | "export") =>
    props.onConfirm?.({
      action,
      format: store.format,
      location: store.location,
      thinking: store.thinking,
      tools: store.tools,
      sanitize: false,
      profile: store.profile,
    })

  const change = (row: Row) => {
    if (row === "format") return setStore("format", store.format === "markdown" ? "json" : "markdown")
    if (row === "location") return setStore("location", store.location === "project" ? "temp" : "project")
    if (row === "profile") return setStore("profile", nextExportProfile(store.profile))
    setStore(row, !store[row])
  }

  const include = (value: boolean) => (value ? "include" : "exclude")
  const options = createMemo(() => [
    {
      title: "Format",
      value: "format" as Row,
      onSelect: () => change("format"),
      footerOverhang: 2,
      footer: <DialogSelectChoice value={store.format} active={selected() === "format"} />,
    },
    {
      title: "Location",
      value: "location" as Row,
      onSelect: () => change("location"),
      footerOverhang: 2,
      footer: <DialogSelectChoice value={store.location} active={selected() === "location"} />,
    },
    // fork: the profile replaces the sanitize-only JSON option (F-023).
    {
      title: "Profile",
      value: "profile" as Row,
      onSelect: () => change("profile"),
      footerOverhang: 2,
      footer: <DialogSelectChoice value={store.profile} active={selected() === "profile"} />,
    },
    ...(store.format === "markdown"
      ? [
          {
            title: "Thinking",
            value: "thinking" as Row,
            onSelect: () => change("thinking"),
            category: "Options",
            footerOverhang: 2,
            footer: <DialogSelectChoice value={include(store.thinking)} active={selected() === "thinking"} />,
          },
          {
            title: "Tools",
            value: "tools" as Row,
            onSelect: () => change("tools"),
            category: "Options",
            footerOverhang: 2,
            footer: <DialogSelectChoice value={include(store.tools)} active={selected() === "tools"} />,
          },
        ]
      : []),
  ])

  return (
    <DialogSelect
      title="Export session"
      renderFilter={false}
      options={options()}
      onMove={(option) => setSelected(option.value)}
      actions={[
        {
          command: "dialog.export.copy",
          title: "copy",
          bind: "c",
          selection: "none",
          group: "primary",
          onTrigger: () => confirm("copy"),
        },
      ]}
      footerHints={[{ title: "save to file", label: "enter", group: "primary" }]}
      bindings={[
        { bind: "left", title: "Previous value", group: "Dialog", run: () => change(selected()) },
        { bind: "right", title: "Next value", group: "Dialog", run: () => change(selected()) },
        { bind: "space", title: "Change export option", group: "Dialog", run: () => change(selected()) },
        { bind: "return", title: "Save to file", group: "Dialog", run: () => confirm("export") },
      ]}
    />
  )
}

function LegacyDialogExportOptions(props: DialogExportOptionsProps) {
  const theme = useTheme().surface("dialog")
  // Same field styling as the question form: only the focused row is highlighted, and the
  // mark alone shows what's checked.
  const markColor = (active: boolean, checked: boolean) =>
    active ? theme.text.formfield.focused : checked ? theme.text.formfield.selected : theme.text.muted
  const labelColor = (active: boolean) => (active ? theme.text.formfield.focused : theme.text.formfield.base)
  const [store, setStore] = createStore({
    format: "markdown" as ExportFormat,
    profile: defaultExportProfile,
    thinking: props.defaultThinking,
    tools: true,
    active: "markdown" as Active,
  })

  const confirm = (action: "copy" | "export") =>
    props.onConfirm?.({
      action,
      format: store.format,
      profile: store.profile,
      thinking: store.thinking,
      tools: store.tools,
      sanitize: false,
    })

  const activate = () => {
    if (store.active === "markdown" || store.active === "json") {
      setStore("format", store.active)
      return
    }
    if (store.active === "profile") setStore("profile", nextExportProfile(store.profile))
    if (store.active === "thinking") setStore("thinking", !store.thinking)
    if (store.active === "tools") setStore("tools", !store.tools)
    if (store.active === "copy" || store.active === "export") confirm(store.active)
  }

  const move = (offset: number) => {
    const options: Active[] =
      store.format === "markdown"
        ? ["markdown", "json", "profile", "thinking", "tools"]
        : ["markdown", "json", "profile"]
    const order: Active[] = [...options, "copy", "export"]
    setStore("active", order[(order.indexOf(store.active) + offset + order.length) % order.length])
  }

  Keymap.createLayer(() => ({
    mode: "modal",
    commands: [
      { bind: "tab", title: "Next export option", group: "Dialog", run: () => move(1) },
      { bind: "shift+tab", title: "Previous export option", group: "Dialog", run: () => move(-1) },
      {
        bind: "return",
        title: "Select export option",
        group: "Dialog",
        run: activate,
      },
    ],
  }))

  const selectFormat = (format: ExportFormat) => {
    setStore("format", format)
    setStore("active", format)
  }

  return (
    <DialogLayout
      header={<DialogHeader title="Export session" />}
      legacyFooter={
        <box flexDirection="row" justifyContent="flex-end" gap={1}>
          <box
            paddingLeft={4}
            paddingRight={4}
            backgroundColor={
              store.active === "copy" ? theme.background.action.primary.focused : theme.background.action.primary.base
            }
            onMouseUp={() => confirm("copy")}
          >
            <text fg={store.active === "copy" ? theme.text.action.primary.focused : theme.text.action.primary.base}>
              Copy
            </text>
          </box>
          <box
            paddingLeft={4}
            paddingRight={4}
            backgroundColor={
              store.active === "export" ? theme.background.action.primary.focused : theme.background.action.primary.base
            }
            onMouseUp={() => confirm("export")}
          >
            <text fg={store.active === "export" ? theme.text.action.primary.focused : theme.text.action.primary.base}>
              Export
            </text>
          </box>
        </box>
      }
    >
      <box gap={1}>
        <box flexDirection="row" gap={1}>
          <text fg={theme.text.base}>Export as:</text>
          <box flexDirection="row" gap={1}>
            <For each={["markdown", "json"] as const}>
              {(format) => (
                <box
                  flexDirection="row"
                  gap={1}
                  paddingLeft={1}
                  paddingRight={1}
                  onMouseUp={() => selectFormat(format)}
                >
                  <text fg={markColor(store.active === format, store.format === format)}>
                    {store.format === format ? "◉" : "○"}
                  </text>
                  <text fg={labelColor(store.active === format)}>{format === "markdown" ? "Markdown" : "JSON"}</text>
                </box>
              )}
            </For>
          </box>
        </box>
        {/* fork: one profile row keeps privacy selection out of the per-format options (F-023). */}
        <box
          flexDirection="row"
          gap={1}
          onMouseUp={() => {
            setStore("active", "profile")
            setStore("profile", nextExportProfile(store.profile))
          }}
        >
          <text fg={labelColor(store.active === "profile")}>Profile: {store.profile}</text>
        </box>
        <Show when={store.format === "markdown"}>
          <box
            flexDirection="row"
            gap={1}
            onMouseUp={() => {
              setStore("active", "thinking")
              setStore("thinking", !store.thinking)
            }}
          >
            <text fg={markColor(store.active === "thinking", store.thinking)}>{store.thinking ? "[x]" : "[ ]"}</text>
            <text fg={labelColor(store.active === "thinking")}>Include thinking</text>
          </box>
          <box
            flexDirection="row"
            gap={1}
            onMouseUp={() => {
              setStore("active", "tools")
              setStore("tools", !store.tools)
            }}
          >
            <text fg={markColor(store.active === "tools", store.tools)}>{store.tools ? "[x]" : "[ ]"}</text>
            <text fg={labelColor(store.active === "tools")}>Include tools</text>
          </box>
        </Show>
      </box>
    </DialogLayout>
  )
}

DialogExportOptions.show = (dialog: DialogContext, defaultThinking: boolean) => {
  return new Promise<{
    action: "copy" | "export"
    format: ExportFormat
    location?: ExportLocation
    thinking: boolean
    tools: boolean
    sanitize: boolean
    profile: ExportProfile
  } | null>((resolve) => {
    dialog.replace(
      () => (
        <DialogExportOptions
          defaultThinking={defaultThinking}
          onConfirm={(options) => resolve(options)}
          onCancel={() => resolve(null)}
        />
      ),
      () => resolve(null),
    )
  })
}
