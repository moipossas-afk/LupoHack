# Troubleshooting

- `lupohack` not found: activate the venv or invoke the executable inside `.venv`.
- `No module named lupohack`: install it with `python -m pip install -e .` from the project root.
- RDAP/web request fails: check DNS, connectivity, and service limits; do not disable TLS validation.
- Web reports a blocked destination: the host resolves to a non-public IP; there is no bypass.
- File permission error: choose a file you can read; the program does not elevate privileges.
- No TCP response: a firewall, filtering, or routing issue can produce the same result; this does not prove that the host is offline.
- Android `ADB missing`: install Android platform tools separately, ensure `adb` is on `PATH`, and run `lupohack android environment`.
- Android `unauthorized`: unlock the phone and accept its USB debugging/RSA prompt. LupoHack does not bypass device authorization.
- Wireless ADB fails: use the current pairing code and pairing port shown on the device, then use the separate current connection port. Ports can change between sessions.
- Termux cannot access ADB or USB: Android version, USB/OTG access, device policy, and root status affect support. See [Android Lab and Termux](ANDROID_LAB.md); no permission bypass is provided.
- scrcpy is unavailable: install it separately from its official source and use a host with a graphical session. It is optional and not installed by LupoHack.
