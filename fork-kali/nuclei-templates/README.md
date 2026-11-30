# Curated Nuclei templates

Version 9 of the toolbox ships two reviewed, read-only templates. They are a fixture check and one conservative
exposure check, not a vulnerability corpus:

- `templates/opencyber-lab-marker.yaml` matches the explicit `OPENCYBER-FUZZ-MARKER` laboratory marker.
- `templates/exposed-dotgit.yaml` reads `/.git/config` and reports a 200 response containing `[core]`.

`manifest.json` is the template-set contract. `cyber_fuzz` passes `-t /opt/opencyber/nuclei-templates/templates` and the
wrapper verifies the manifest id against the selected profile. The build runs `nuclei -validate` over this
directory, so a broken template fails the image rather than a job.

Rules for changes:

- GET only, no payloads, fuzzing, interactsh, headless or state-changing methods.
- A match is an observation. Do not describe it as a confirmed vulnerability.
- Bump `manifest.json` `version` and the image version when the reviewed set changes.
