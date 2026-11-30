async function load() {
  const profile = await fetch("/api/profile")
  await fetch("/login", { method: "POST", body: "{}" })
  await axios.post("/api/preferences", { theme: "dark" })
  const exportUrl = "/api/export?format=csv"
  await fetch(exportUrl)
  history.pushState({}, "", "/settings/security")
  const legacy = "/api/v2/legacy/report"
  await fetch("https://telemetry.northwind.test/api/collect")
  return { profile, legacy }
}
load()
