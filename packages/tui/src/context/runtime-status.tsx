import { createSignal, onMount, useContext } from "solid-js"
import { errorMessage } from "../util/error"
import { createSimpleContext } from "./helper"

export type RuntimeState = "ready" | "legacy" | "missing" | "invalid"

export type RuntimeStatus = {
  state: RuntimeState
  // The configured backend; null when no valid configuration exists.
  backend: string | null
  image: string | null
  managed: boolean
  path: string
  message: string
}

export type RuntimeProgress = {
  phase: string
  message: string
  percent?: number
}

// The CLI provides this source to the TUI. It keeps the TUI independent from the runtime implementation and lets
// tests mount the dialog with a fake source.
export type RuntimeSource = {
  status(): Promise<RuntimeStatus>
  setup(onProgress: (event: RuntimeProgress) => void): Promise<RuntimeStatus>
  doctor(): Promise<string>
}

const runtimeStatus = createSimpleContext({
  name: "RuntimeStatus",
  init: (props: { source?: RuntimeSource }) => {
    const [status, setStatus] = createSignal<RuntimeStatus>()
    const [busy, setBusy] = createSignal<"checking" | "setting_up" | "doctor">()
    const [progress, setProgress] = createSignal<RuntimeProgress>()
    const [doctor, setDoctor] = createSignal<string>()
    const [error, setError] = createSignal<string>()
    const [dismissed, setDismissed] = createSignal(false)

    const refresh = async () => {
      if (!props.source) return
      setBusy("checking")
      setError(undefined)
      await props.source.status().then(setStatus, (cause) => setError(errorMessage(cause)))
      setBusy(undefined)
    }

    // A second Set up while the first is running would race two WSL imports and cleanups.
    let installing = false
    const setup = async () => {
      if (!props.source || installing) return
      installing = true
      setBusy("setting_up")
      setError(undefined)
      setDoctor(undefined)
      await props.source
        .setup((event) => setProgress(event))
        .then((next) => {
          setStatus(next)
          setDismissed(false)
        }, (cause) => setError(errorMessage(cause)))
        .finally(() => {
          installing = false
          setBusy(undefined)
          setProgress(undefined)
        })
    }

    const check = async () => {
      if (!props.source) return
      setBusy("doctor")
      setError(undefined)
      await props.source.doctor().then(setDoctor, (cause) => setError(errorMessage(cause)))
      setBusy(undefined)
    }

    onMount(() => void refresh())

    return {
      status,
      busy,
      progress,
      doctor,
      error,
      dismissed,
      dismiss: () => setDismissed(true),
      refresh,
      setup,
      check,
    }
  },
})

export const RuntimeStatusProvider = runtimeStatus.provider

// Optional because hosts other than the CLI TUI can render the shared Home route without the runtime source.
// The notice and dialog stay hidden there instead of taking the whole session down.
export function useRuntimeStatus() {
  return useContext(runtimeStatus.context)
}
