# Nexus AI workspace

This is the standard personal Codespaces template used by Nexus AI. The pinned controller starts OpenCode 2.6.7 and the real Chromium / Playwright / KasmVNC browser with a verified prebuilt browser image when using the standard Nexus gateway. A single Codespace serves its owning chat. The controller and browser are isolated from the project directory; no user credentials or per-account configuration are included in this repository.

The managed project lives in `project/`. The private agent and preview ports are configured by `.devcontainer/devcontainer.json`. The old plaintext relay is not used.

The standard browser pulls the anonymously accessible GHCR image pinned by `agent/codespace/browser-runtime/image.lock`; it does not compile Chromium or Kasm at Codespace startup. GitHub Actions verifies the image and real isolated browser lifecycle. If the expected digest cannot be pulled, the browser stays unavailable rather than falling back to a legacy runtime.
