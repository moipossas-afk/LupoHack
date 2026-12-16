# Android Lab and Termux

LupoHack's Android Lab is a native part of its Python terminal CLI. It uses the external Android Debug Bridge (ADB) for authorized device administration. Screen mirroring uses the optional external `scrcpy` application. Neither tool is bundled with LupoHack, installed by its Python package, or required for the rest of LupoHack.

The current implementation is a terminal interface, not a web dashboard or Android app. It was tested with mocked ADB responses only. This development environment had no Android device, `adb`, `scrcpy`, or Termux, so real-device, USB, wireless, mirroring, and Termux behavior remain unverified.

## Requirements and startup

LupoHack requires Python 3.11 or later. Android functions also require an ADB executable on `PATH`; the mirroring command additionally requires `scrcpy` and a working graphical desktop session. Check actual availability with:

```bash
lupohack android environment
lupohack android devices
```

For Debian-family Linux distributions, install ADB and scrcpy from that distribution's package manager when available. Package names and versions vary. For example, on distributions that provide these package names:

```bash
sudo apt update
sudo apt install android-tools-adb scrcpy
```

LupoHack does not install either executable for you. Consult the [official Android ADB documentation](https://developer.android.com/tools/adb) and [scrcpy project](https://github.com/Genymobile/scrcpy) for platform-specific installation instructions.

## Connect a USB device

1. Enable Developer options and USB debugging on the Android device.
2. Connect the device using a data-capable USB cable. Install the manufacturer's USB driver on Windows if the operating system requires it.
3. Start the ADB server and list devices:

   ```bash
   lupohack android server start
   lupohack android devices
   ```

4. Accept the RSA debugging prompt on the device. ADB should show its state as `device` after authorization. That state means ADB has an authorized transport; it does not prove device ownership or legal authority.
5. Select the exact serial shown by ADB:

   ```bash
   lupohack android select SERIAL
   lupohack android info --authorized
   ```

The `--authorized` flag is an explicit acknowledgement for commands that interact with a device. It does not bypass Android authorization. When multiple devices are connected, specify `--serial SERIAL` or select one; LupoHack does not choose the first device implicitly.

## Wireless debugging and pairing

For Android Wireless debugging, use a trusted network and follow the prompts shown on the device. On supported Android versions, enable Wireless debugging under Developer options. Pairing and connection use separate, device-displayed ports that can change between sessions.

```bash
lupohack android pair DEVICE_IP PAIRING_PORT --authorized
lupohack android connect DEVICE_IP CONNECTION_PORT --authorized
lupohack android devices
lupohack android select DEVICE_IP:CONNECTION_PORT
```

Enter the six-digit pairing code only at the hidden prompt. LupoHack redacts the code from its returned result and does not add it to local operation history. ADB receives the code as an argument to its process, so a local process inspector could briefly see it while pairing runs. Do not pair over an untrusted network or share the code.

Use legacy TCP/IP mode only when the device supports it and the network is trusted. The operation requires an exact confirmation because it can expose an ADB listener on the network:

```bash
lupohack android tcpip 5555 --serial SERIAL --authorized
```

Return to USB mode when supported:

```bash
lupohack android usb --serial SERIAL --authorized
```

`lupohack android disconnect --host DEVICE_IP --port PORT --authorized` disconnects one TCP/IP transport. `lupohack android disconnect --all --authorized` disconnects every ADB TCP/IP transport, but does not disconnect USB devices. Stopping or restarting the ADB server affects other local programs using that ADB server and requires typed confirmation.

See the [official Android wireless-debugging instructions](https://developer.android.com/studio/command-line/adb) for Android-side setup and current platform requirements.

## Available operations and limits

Use `lupohack android --help` and `lupohack android COMMAND --help` for exact syntax.

- **Device connection:** list ADB states, select an authorized online serial, pair, connect, disconnect TCP/IP transports, and start/stop/restart the local ADB server. Device discovery distinguishes online, unauthorized, offline, no-permissions, and disconnected states. ADB cannot determine whether an absent device is merely disconnected or waiting for a user to open its Wireless debugging pairing screen; LupoHack reports that as unknown rather than guessing.
- **Device information:** read model, manufacturer, Android and SDK versions, build fingerprint, architecture, screen resolution, battery fields, `/data` storage, memory, and Android hardware-feature declarations when ADB permits. Failed queries are marked as partial or unknown. Network details are not collected.
- **Screenshots:** `lupohack android screenshot --serial SERIAL --authorized` captures the currently visible screen to local LupoHack data after confirmation. List saved screenshots with `lupohack android captures` or filter by `--serial SERIAL`. Screenshots may contain sensitive information; protect the local account and files.
- **Mirroring and control:** `lupohack android mirror --serial SERIAL --authorized` launches a visible external `scrcpy` window after confirmation. Audio forwarding is disabled. LupoHack does not embed the window or install scrcpy. Close the window to end mirroring; LupoHack also supervises its launched process and handles interruption.
- **Device shell:** `lupohack android shell --serial SERIAL --authorized` opens an interactive command-by-command ADB shell after confirmation. Each entered command runs in a fresh remote shell, so a changed working directory or environment does not persist. `help`, `history`, `clear`, and `exit` are local controls. Entered commands are held in memory for that session and are not stored in LupoHack history. ADB shell commands can modify or delete device data. The one-command form is `lupohack android shell --serial SERIAL --authorized --command 'COMMAND'`.
- **Applications:** list third-party packages with `lupohack android apps list --serial SERIAL --authorized`; pass `--all` to include system packages. `apps info PACKAGE` shows selected package metadata; `apps state PACKAGE` checks the process and whether Android reports the package as disabled. `apps launch PACKAGE`, `apps stop PACKAGE`, and `apps restart PACKAGE` act on one package, with confirmation for changes. Install a local APK with `apps install PATH`; uninstall and APK extraction also require confirmation. APK extraction is limited to 200 MB and copies APK files only, not private app data.
- **Power:** `lupohack android power reboot --serial SERIAL --authorized` performs a normal, confirmed reboot. It does not wipe data.

All device commands that act on a device require `--authorized` and an authorized, online ADB serial. ADB invocations use argument arrays rather than a local shell. Device pairing and connection are limited to explicitly supplied endpoints. The program does not attempt to bypass Android security controls.

## Camera, microphone, lock, and app-state features

LupoHack does **not** capture or stream camera, microphone, or device audio. The device-information command can report whether Android declares camera or microphone hardware features, but this does not test the sensor, request permissions, or start a session. Android camera and microphone permissions are granted to Android applications. A terminal CLI cannot request those runtime permissions on behalf of an app. A future test would require a separate, visible Android companion app with clear permission prompts and start/stop controls. No covert or background capture is included.

A portable stock ADB command for locking an arbitrary Android device was not established, so device lock and unsupported reboot modes are not offered. The app-state view is read-only except that its process probe can report `unknown` when the device denies the query. Enable, disable, suspend, and resume actions are not implemented. System-package restrictions remain in force.

## Termux installation

Termux is an Android terminal environment, not a supported replacement for a desktop Android development host. The official Termux project publishes installation options through F-Droid and GitHub. Install Termux and its add-ons from a consistent signing source; do not mix APK sources for Termux and its plugins.

In Termux, install Git, Python, and Android's command-line platform tools, then create a virtual environment and install LupoHack from the public repository:

```bash
pkg update
pkg install -y git python android-tools
python --version
git clone https://github.com/moipossas-afk/LupoHack.git
cd LupoHack
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
lupohack --help
lupohack diagnostics
lupohack android environment
lupohack
```

The exact package names above follow the official Termux package definitions. This installation sequence has not been run on a Termux device. LupoHack requires Python 3.11 or later; check `python --version` and stop if the installed version is older. No Termux-specific installer, root configuration, or permission workaround is included.

Termux may run the LupoHack CLI while individual Android integrations remain unavailable. ADB server behavior, USB access/OTG, wireless pairing, local-device debugging, mDNS, and OEM restrictions depend on Android version and device configuration. The `android-tools` package provides ADB client tools, but it does not guarantee that a non-root Termux process can access the host device's USB interface or debug the same Android installation. Use a desktop Linux/Windows/macOS host with ADB and a device-authorized connection when Termux cannot reach the target. `scrcpy` needs a graphical display and is not promised to work inside Termux. Camera and microphone capture remain unimplemented on every platform.

The official sources are the [Termux project](https://github.com/termux/termux-app), its [Python package definition](https://github.com/termux/termux-packages/blob/master/packages/python/build.sh), and its [Android tools package definition](https://github.com/termux/termux-packages/blob/master/packages/android-tools/build.sh).

## Troubleshooting and security

- **ADB missing:** install the platform's ADB package separately, ensure `adb` is on `PATH`, then rerun `lupohack android environment`.
- **Unauthorized:** unlock the device and accept its RSA debugging prompt. Revoke USB debugging authorizations on the device if needed, reconnect, and approve the new prompt. Do not try to bypass the prompt.
- **Offline or no device:** check the USB data cable, debugging setting, device driver, host permissions, and the exact `adb devices -l` output. LupoHack reports ADB's state; it cannot fix host driver or OEM problems.
- **Wireless pairing fails:** verify both devices are on the expected trusted network and use the current pairing port and code shown on the phone. Use the separate connection port for `connect`. Ports may change after toggling Wireless debugging.
- **Multiple devices:** select an exact serial with `lupohack android select SERIAL` or pass `--serial SERIAL` on each command.
- **scrcpy missing or fails:** install scrcpy separately from its official source and confirm the host has a graphical session. LupoHack does not install or silently background it.
- **Termux operations unavailable:** inspect `lupohack android environment`, `lupohack diagnostics`, and `lupohack android devices`. Missing ADB, inaccessible USB, or unsupported GUI capabilities are expected platform limitations, not authorization bypasses.

Android operation summaries and textual results are recorded in LupoHack's local history. Depending on the command, this can include device serials, endpoints, package names, device metadata, and local capture/APK paths. The pairing code is redacted, interactive shell command history remains in memory only, and screenshot/APK contents are not copied into the history record. Review local history and exports before sharing them.

Keep USB debugging and wireless debugging disabled when not needed. Pair only on trusted networks, disconnect wireless ADB sessions when finished, protect local screenshots and extracted APKs, and review shell commands before running them. Do not connect devices or inspect data without the owner's informed authorization.
