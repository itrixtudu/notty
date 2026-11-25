# Repository Guidelines

## Project Lifecycle: GREENFIELD

Treat this project as greenfield until the branch is named exactly `v1.0.0`,
or the user explicitly changes this instruction. Check the current branch with
`git branch --show-current`; prerelease names such as `v1.0.0c-rc1` still count
as greenfield. If the branch cannot be determined, retain greenfield status.

During greenfield development, prefer one clear implementation and setup flow.
Do not preserve legacy interfaces, compatibility layers, migration paths, or
fallback wizards solely for backward compatibility. Existing code does not by
itself establish a compatibility requirement. Simplify or replace obsolete
behavior within the requested scope. This does not authorize deleting user
data or making unrelated changes.

## Project Structure & Module Organization

This repository is a Node.js/Next.js MCP terminal service. Server entrypoints live at the root (`server.js`, `main.js`, `proxy.js`) and reusable server logic is in `lib/`. Next.js routes are in `pages/`, with API routes under `pages/api/`. React UI components are in `components/`, shared hooks in `hooks/`, global CSS in `styles/`, runtime config in `config/`, and operational scripts in `scripts/`. Bundled `Dockerfile*` files under `docker/` and launchers under `scripts/` support containerized workflows; their build context remains the repository root. ANSI art, durdraw material, and other assets are under `ansi/`, `art/`, and `dist/`. Documentation lives in `README.md`, `docs/`, and `collab/`.

## Build, Test, and Development Commands

If a required dependency is missing, stop the work that needs it and ask the
user to retrieve or provide it. State which dependency is missing and what it
blocks. Do not search for alternative copies, fetch, download, or install the
missing dependency automatically. Continue independent work that uses already
available dependencies. This applies inside containers as well as on the host.

Never run `npm`, `npx`, or `npm exec` on the host. Package installation,
tests, builds, audits, and packaging must run inside a container.

- `./scripts/release-audit.sh`: host entrypoint for the clean install, deterministic
  tests, production build, advisory check, and package inspection. Docker is
  mandatory and the script has no host-package-manager fallback.
- `./scripts/build-nosh.sh`: build the local Nosh image; package-manager commands run
  in the Docker build.
- `./scripts/nosh.sh`: launch or attach to the project container.
- Inside a Nosh container only, `npm run dev:ui`, `npm run start`,
  `npm run start:sse`, `npm run start:stdio`, and targeted package scripts are
  available for interactive development.
- `bash scripts/test.sh`: run the Docker-backed MCP terminal flow; requires
  Docker and usually `jq`.

### Setup web environment

`nosh setup` launches the local setup image and a user-owned Python helper.
The UI is accessible only at `127.0.0.1`; its container has no network and listens
on a private Unix socket. The host helper uses Python's standard library.
The launcher builds a missing setup image through `scripts/build-nosh-setup.sh`,
including custom tags selected by `NOSH_SETUP_UI_IMAGE`. Docker builds may acquire
base images and npm dependencies inside containers. Ask the user to provide Docker
when missing. Other missing dependencies must not be installed automatically.
Textual is retired; do not restore a TUI fallback or pip bootstrap.
See `docs/nosh-setup.md` for tests and the service boundary.

## Coding Style & Naming Conventions

Use modern ES modules (`"type": "module"`) and keep JavaScript indentation at two spaces, matching the existing files. Prefer descriptive camelCase for variables/functions, PascalCase for React components, and kebab-case for shell scripts and launcher names. Keep API route filenames aligned with their URL paths, for example `pages/api/terminals/[id]/read.js`. No project-wide formatter is configured, so preserve local style and avoid unrelated reformatting.

NOSH Design Principle #42: Do not make the boundary more interesting than the task.

### Security and usability

Nosh makes security easy for everyone. Complete routine operations with safe
defaults and minimal interaction. Automatically resolve issues that can be
safely and reliably handled within the requested scope. Treat an explicit
command as authorization for its documented effects; ask for confirmation only
when a meaningful decision remains, such as affecting another project's shared
resources.

Every interruption must earn its friction: explain what happened, why it
matters, why Nosh needs user involvement, and the concrete next steps. Include
the smallest actionable command when known, how to resume, and whether changes
have already started. When the repair is uncertain, provide a targeted
diagnostic step instead of guessing. Routine housekeeping belongs in the tool;
security checks and user-data protection remain part of the implementation.

These principles do not change the dependency-acquisition or container-only
development rules above.

## Testing Guidelines

If validation requires Docker or eBPF/BPF, notify the user after implementation
with the exact commands to run on the host, any required privileges or
prerequisites, and the expected result. Clearly distinguish checks completed in
the implementation environment from checks left for the user; do not imply that
an unrun Docker or kernel-level test passed.

Treat `./scripts/release-audit.sh` as the host-side baseline. When already inside a
container, the underlying deterministic test and build package scripts plus
targeted MCP smoke scripts in `scripts/` are the baseline checks. For
terminal/MCP behavior, include both HTTP and SSE flows when practical. Name
new test or smoke scripts by behavior, such as `scripts/sse-roundtrip.mjs`.

## Commit & Pull Request Guidelines

Recent commits use short, lowercase, imperative or note-style subjects (`scripts`, `updates`, `nosh`). Keep commits focused and avoid bundling unrelated formatting. Pull requests should describe the behavior changed, list commands run, note any Docker or environment assumptions, and include screenshots for visible UI changes.

## Security & Configuration Tips

Do not commit OAuth tokens, spawn OTPs, or local host overrides. Document required environment variables such as `NOTTY_OAUTH_*`, `NOTTY_MCP_SPAWN_OTP`, `PORT`, and `NOTTY_PUBLIC_HOST` in PR notes when they affect testing.




