# Fleet Extensions

A collection of Go-based osquery extensions for Fleet and osquery, providing additional tables and integrations for Linux, macOS, and Windows systems.

> [!NOTE]
> Several of these extensions are now built into Fleet's agent (fleetd). They're listed under [Archived extensions](#archived-extensions): use their tables in Fleet instead.

## Extensions Summary

| Extension              | Description                                              | Platform(s)         |
|-----------------------|----------------------------------------------------------|---------------------|
| [snap_packages](snap_packages/README.md)         | Snap package information as a native osquery table       | Linux               |
| [macos_compatibility](macos_compatibility/README.md)   | macOS hardware/software compatibility table              | macOS               |
| [system_profiler](system_profiler/README.md)       | macOS system profiler information as a native table      | macOS               |
| [nuget_packages](nuget_packages/README.md)         | NuGet package search results as a native osquery table   | macOS, Windows      |
| [brew_list](brew_list/README.md)                   | Homebrew package information as a native osquery table   | macOS, Linux        |
| [msft_defender](msft_defender/README.md)           | Access Microsoft Defender health using the `mdatp` binary | macOS               |
| [mise](mise/README.md)                             | Mise-installed tools and versions as a native osquery table | macOS, Linux     |
| [secureboot_cert_update](secureboot_cert_update/README.md) | Secure Boot 2023 certificate rollout status and recommended actions | Windows |
| [windows_yellowkey](windows_yellowkey/README.md) | Per-host verdict for the YellowKey BitLocker bypass (CVE-2026-45585) | Windows |

## Extension Details

### [snap_packages](snap_packages/README.md)
- **Description:** Provides snap package information as a native osquery table.
- **Platforms:** Linux
- **Binaries:** `snap_packages-amd64.ext`, `snap_packages-arm64.ext`
- **Installation:** Automated install script available for Ubuntu systems

### [macos_compatibility](macos_compatibility/README.md)
- **Description:** Shows the compatibility of Mac hardware with the latest macOS versions.
- **Platforms:** macOS (Intel and Apple Silicon)
- **Binaries:** `macos_compatibility-x86_64.ext`, `macos_compatibility-arm64.ext`, `macos_compatibility.ext`

### [system_profiler](system_profiler/README.md)
- **Description:** Provides macOS system profiler information as a native osquery table.
- **Platforms:** macOS (Intel and Apple Silicon)
- **Binaries:** `system_profiler-x86_64.ext`, `system_profiler-arm64.ext`, `system_profiler.ext`

### [nuget_packages](nuget_packages/README.md)
- **Description:** Provides NuGet package search results as a native osquery table. Runs `nuget search` and parses the output.
- **Platforms:** macOS (Intel and Apple Silicon), Windows (amd64, arm64)
- **Binaries:** `nuget_packages-x86_64.ext`, `nuget_packages-arm64.ext`, `nuget_packages.ext`, `nuget_packages-amd64.exe`, `nuget_packages-arm64.exe`

### [brew_list](brew_list/README.md)
- **Description:** Provides Homebrew package information as a native osquery table. Lists installed packages with versions, installation paths, and package types (cask vs formula).
- **Platforms:** macOS (Intel and Apple Silicon), Linux (with Linuxbrew)
- **Binaries:** `brew_list.ext`
- **Tables:** `brew_list`

### [mise](mise/README.md)
- **Description:** Exposes tools installed by the `mise` version manager, including tool name, version, install path, and install time.
- **Platforms:** macOS (Intel and Apple Silicon), Linux
- **Binaries:** `mise-x86_64.ext`, `mise-arm64.ext`, `mise.ext`
- **Tables:** `mise_installs`

### [msft_defender](msft_defender/README.md)
- **Description:** Creates an `mdatp_status` table that contains comprehensive information about Microsoft Defender for Endpoint's current status, configuration, and health on macOS systems.
- **Platforms:** macOS (Intel and Apple Silicon)
- **Binaries:** `mdatp_extension-arm64.ext`, `mdatp_extension-x86_64.ext`, `mdatp_extension.ext`
- **Tables:** `mdatp_status`

### [secureboot_cert_update](secureboot_cert_update/README.md)
- **Description:** Surfaces a device's progress through Microsoft's Secure Boot 2023 certificate rollout, including derived state, recommended actions, and registry/event-log signals.
- **Platforms:** Windows (amd64, arm64)
- **Binaries:** `secureboot_cert_update-amd64.exe`, `secureboot_cert_update-arm64.exe`
- **Tables:** `secureboot_cert_update`

### [windows_yellowkey](windows_yellowkey/README.md)
- **Description:** Returns one row of per-host verdict for the YellowKey BitLocker bypass (CVE-2026-45585). Reads OS, WinRE state, BitLocker key protectors, and a mitigation marker to derive `state`.
- **Platforms:** Windows (amd64, arm64)
- **Binaries:** `windows_yellowkey-amd64.exe`, `windows_yellowkey-arm64.exe`
- **Tables:** `windows_yellowkey`

## Archived extensions

Fleet's agent (fleetd) now includes the tables from these extensions, so you no longer need to deploy them. Use the tables in Fleet instead. Their code stays here for reference, but they're no longer maintained, and their binaries on the `latest` release won't be updated. Each extension's README lists what changes when you move to Fleet's table.

| Extension | Use in Fleet instead | fleetd version | Platform(s) |
|-----------|----------------------|----------------|-------------|
| [ai_agent_sessions](ai_agent_sessions/README.md) | [`ai_agent_sessions`](https://fleetdm.com/tables/ai_agent_sessions), [`ai_agent_session_messages`](https://fleetdm.com/tables/ai_agent_session_messages) | 1.64.0 | macOS, Linux, Windows |
| [apple_accounts](apple_accounts/README.md) | [`apple_accounts`](https://fleetdm.com/tables/apple_accounts) | 1.65.0 | macOS |
| [homebrew_outdated](homebrew_outdated/README.md) | [`homebrew_outdated`](https://fleetdm.com/tables/homebrew_outdated) | 1.60.0 | macOS |
| [local_network_permissions](local_network_permissions/README.md) | [`local_network_permissions`](https://fleetdm.com/tables/local_network_permissions), from the [Mac Admins osquery extension](https://github.com/macadmins/osquery-extension) | 1.54.0 | macOS |
| [santa](santa/README.md) | [`santa_status`](https://fleetdm.com/tables/santa_status), [`santa_allowed`](https://fleetdm.com/tables/santa_allowed), [`santa_denied`](https://fleetdm.com/tables/santa_denied). fleetd has no `santa_rules` table. | 1.49.1 | macOS |
| [softwareupdate](softwareupdate/README.md) | [`software_update`](https://fleetdm.com/tables/software_update) | 1.63.0 | macOS |
| [sshd_config](sshd_config/README.md) | [`fleetd_sshd_config`](https://fleetdm.com/tables/fleetd_sshd_config) | 1.65.0 | macOS, Linux |

Remove an archived extension from hosts once they run a fleetd version that includes its tables. Where the extension and fleetd register a table with the same name, osquery registers only one of them, so queries can keep reaching the extension's table instead of Fleet's.

## Automated Builds

This repository uses GitHub Actions to automatically build and release extensions when changes are pushed to the `main` branch. Each extension has its own workflow that:

- **Triggers on changes** to the extension's directory in the `main` branch
- **Builds binaries** for all supported platforms
- **Creates a GitHub release** with the tag `latest`
- **Uploads the appropriate binaries** as release assets

Archived extensions have no workflow and are no longer built or released.

Extensions can also be built manually using the instructions below.

## Building Extensions

Each extension is self-contained in its own directory. To build an extension:

1. Navigate to the extension directory (e.g., `cd snap_packages`)
2. Install dependencies:
   ```bash
   make deps
   ```
3. Build the extension:
   - For **macOS extensions** (`macos_compatibility`, `system_profiler`, `nuget_packages`, `brew_list`, `mise`, `mdatp_status`):
     ```bash
     make build
     ```
     This produces:
     - A universal binary: `<extension>.ext` (works on both Intel and Apple Silicon Macs)
     - Architecture-specific binaries: `<extension>-x86_64.ext` (Intel), `<extension>-arm64.ext` (Apple Silicon)
   - For **Linux extension** (`snap_packages`):
     ```bash
     make build
     ```
     This produces:
     - `snap_packages-amd64.ext` (for x86_64/amd64 Linux)
     - `snap_packages-arm64.ext` (for ARM64 Linux)
   - For **Cross-platform extension** (`brew_list`):
     ```bash
     make build
     ```
     This produces:
     - `brew_list.ext` (works on macOS and Linux with Homebrew/Linuxbrew)
   - For **Windows-only extensions** (`secureboot_cert_update`, `windows_yellowkey`):
     ```bash
     make build
     ```
     This produces:
     - `<extension>-amd64.exe` (for 64-bit Intel/AMD Windows)
     - `<extension>-arm64.exe` (for 64-bit ARM Windows)
   - For **Windows binaries from cross-platform extension** (`nuget_packages`):
     ```bash
     make windows
     ```
     This produces:
     - `nuget_packages-amd64.exe` (for 64-bit Intel/AMD Windows)
     - `nuget_packages-arm64.exe` (for 64-bit ARM Windows)

## Usage

Extensions can be used with [Fleet](https://fleetdm.com/) or standard [osquery](https://osquery.io/):

### With Fleet
```bash
sudo orbit shell -- --extension <extension_name>.ext --allow-unsafe
```

### With osquery
```bash
osqueryi --extension=/path/to/<extension_name>.ext
```

See each extension's README for table schemas, example queries, and more details.

## License

This project is licensed under the same terms as the parent project. See LICENSE for details.
