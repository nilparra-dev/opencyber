/** @jsxImportSource @opentui/solid */
import { testRender } from "@opentui/solid"
import { test } from "bun:test"
import { onCleanup } from "solid-js"
import { DialogRuntime } from "../../src/component/dialog-runtime"
import { ConfigProvider } from "../../src/config"
import { Keymap } from "../../src/context/keymap"
import {
  RuntimeStatusProvider,
  type RuntimeSource,
  type RuntimeStatus,
} from "../../src/context/runtime-status"
import { ThemeProvider } from "../../src/context/theme"
import { DialogProvider } from "../../src/ui/dialog"
import { ToastProvider } from "../../src/ui/toast"
import { emptyThemeSource, tmpdir } from "../fixture/fixture"
import { TestTuiContexts } from "../fixture/tui-environment"
import { createTuiResolvedConfig } from "../fixture/tui-runtime"

test("the runtime dialog installs a missing runtime and then checks it", async () => {
  await using temporary = await tmpdir()
  const ready: RuntimeStatus = {
    state: "ready",
    backend: "wsl",
    image: "sha256:" + "b".repeat(64),
    managed: true,
    path: temporary.path + "/opencyber-runtime.jsonc",
    message: "Managed runtime configured",
  }
  const source: RuntimeSource = {
    status: async () => ({
      state: "missing",
      backend: null,
      image: null,
      managed: false,
      path: temporary.path + "/opencyber-runtime.jsonc",
      message: "No assessment runtime is configured.",
    }),
    setup: async (onProgress) => {
      onProgress({ phase: "download", message: "Downloading the assessment runtime…", percent: 42 })
      return ready
    },
    doctor: async () => "WSL2 Podman: ready\nReady: yes",
  }
  const app = await testRender(
    () => (
      <TestTuiContexts directory={temporary.path} paths={{ state: temporary.path }}>
        <ConfigProvider config={createTuiResolvedConfig()}>
          <ThemeProvider mode="dark" source={emptyThemeSource}>
            <Keymap.Provider>
              <ToastProvider>
                <DialogProvider>
                  <RuntimeStatusProvider source={source}>
                    <ModalRuntime />
                  </RuntimeStatusProvider>
                </DialogProvider>
              </ToastProvider>
            </Keymap.Provider>
          </ThemeProvider>
        </ConfigProvider>
      </TestTuiContexts>
    ),
    { width: 80, height: 24, kittyKeyboard: true },
  )

  try {
    app.renderer.start()
    await app.waitForFrame((frame) => frame.includes("The assessment runtime is not installed") && frame.includes("Set up"))
    app.mockInput.pressEnter()
    await app.waitForFrame((frame) => frame.includes("Managed runtime") && frame.includes("wsl"))
    app.mockInput.pressEnter()
    await app.waitForFrame((frame) => frame.includes("WSL2 Podman: ready") && frame.includes("Ready: yes"))
  } finally {
    app.renderer.destroy()
  }
})

function ModalRuntime() {
  onCleanup(Keymap.use().mode.push("modal"))
  return <DialogRuntime />
}
