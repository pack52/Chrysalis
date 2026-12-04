# Chrysalis

Chrysalis wraps any raw shellcode (PIC) payload into a native Windows EXE. It is a generic loader — it accepts any Mythic agent that declares `format=shellcode` in its `build_metadata`.

## Loader types

| `loader_type`  | Entry point                     | Link flags    | Use case                            |
|----------------|---------------------------------|---------------|-------------------------------------|
| `simple_exe`   | `WinMain` (windowless)          | `-mwindows`   | General-purpose interactive use     |
| `service_exe`  | `main` → `StartServiceCtrlDispatcher` | `-mconsole` | Install as a Windows service via SCM |

## Parameters

| Parameter      | Default      | Description                                                             |
|----------------|--------------|-------------------------------------------------------------------------|
| `loader_type`  | `simple_exe` | Loader template to use                                                  |
| `service_name` | `SvcHost`    | Service name passed to `RegisterServiceCtrlHandler` (`service_exe` only). Must match the name used when creating the service with `sc create` or `CreateService`. |

## Usage

1. Build a Tentaculus (or other shellcode-output) payload.
2. In the Mythic UI, create a new payload → select **chrysalis** → choose the base payload.
3. Set `loader_type` and `service_name` as needed.
4. Download the resulting `.exe`.

### Installing as a service (service_exe)

```
sc create <service_name> binPath= "C:\path\to\payload.exe"
sc start <service_name>
```

The binary signals `SERVICE_RUNNING` immediately on start, so `sc start` returns without timing out. Shellcode runs on a background thread.

## Requirements

- **Compiler**: `x86_64-w64-mingw32-gcc` (mingw-w64, included in the Docker image)
- **Wrapped payload**: raw x64 shellcode (MZ/PE headers are rejected)

## Mythic CLI install

```
./mythic-cli install github pack52/Chrysalis
```
