# Nexus AI workspace

This is the standard personal Codespaces template used by Nexus AI. The pinned controller starts OpenCode 2.6.7 and the real Chromium / Playwright / KasmVNC browser when the authenticated Nexus gateway advertises browser availability. A single Codespace serves its owning chat. The controller and browser are isolated from the project directory; no user credentials or per-account configuration are included in this repository.

The managed project lives in `project/`. The private agent and preview ports are configured by `.devcontainer/devcontainer.json`. The old plaintext relay is not used.
