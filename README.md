# Deauther
Deauths clients from a target Wi‑Fi AP using aircrack‑ng, with channel tracking that follows AP channel hopping. Designed for authorized testing and lab environments. Works well alongside Evil Twin captive portal workflows (e.g., airgeddon) for reliable deauth.

## Prerequisites
- Linux with a monitor‑capable wireless adapter
- Python 3.8 or later. The installer uses Bash.
- `iw`, `ip` (iproute2), and `stdbuf`
- aircrack‑ng suite: `airodump-ng`, `aireplay-ng`
- Root privileges (or equivalent) to enable monitor mode and run aircrack‑ng tools

## Python entry point

`install.sh` copies `deauther.py` to `/usr/local/bin/deauther` and
`deauther.ini` to `/usr/local/bin/deauther.ini`. Reinstalling keeps an
existing INI file.

## Configuration

The script reads [`deauther.ini`](deauther.ini) from the directory
containing the script. It uses built-in defaults when that file is absent.

Set `SETTINGS_FILE` to select a different INI file. Settings belong in the
`[deauther]` section. `DEFAULT_IFACES` is a comma-separated list in preference
order. Numeric environment variables take precedence over their INI values.

## Uninstall
### System-wide
```bash
sudo rm -f /usr/local/bin/deauther
```
Remove `/usr/local/bin/deauther.ini` as well if you no longer need your settings.

### User-only
```bash
rm -f ~/.local/bin/deauther
```

## Usage
```bash
sudo deauther -bssid AA:BB:CC:DD:EE:FF -i wlan1
sudo deauther -ssid "MyWiFi"
sudo deauther -ssid "MyWiFi" -stopfile "/tmp/stop*now.txt"
```

## Options
```
-bssid     Target AP BSSID (MAC), e.g., AA:BB:CC:DD:EE:FF
-ssid      Target AP SSID (ESSID), e.g., MyWiFi
-i         Monitor-capable interface (optional)
-stopfile  A file path or wildcard (globs supported); if any match exists, the program exits cleanly
-h         Show help
```

## Notes
- The script will attempt to switch the interface to monitor mode if needed.
- Use only on networks you own or have explicit permission to test.
- Many Wi‑Fi cards do not support extended 2.4GHz channels (often 12–14), depending on region and driver.
- If a target channel cannot be set (driver/adapter limitation), the script skips deauth for that round and falls back to channel 11.

## Troubleshooting
- `Interface not found`: Verify the interface name with `ip link` and pass `-i`.
- `Monitor mode verification failed`: Ensure the adapter supports monitor mode and try `sudo`.
- `Missing command`: Install `aircrack-ng` and `iw` from your distro packages.

## Evil Twin / airgeddon Integration
For Evil Twin captive portal workflows (e.g., airgeddon), use `-stopfile` to stop deauth after the portal captures credentials. The deauth adapter must be different from the adapter running AP mode. If the target has both 2.4GHz and 5GHz networks, you typically need two Wi‑Fi adapters to deauth both bands.

Example:
```bash
sudo deauther -bssid AA:BB:CC:DD:EE:FF -i wlan1 -stopfile /root/evil_twin_captive_portal_password-*
```

## Security and Safety
- Running this will disrupt wireless connectivity for the target AP and its clients.
- Ensure you have explicit permission before use.

## Legal
This tool is intended for authorized security testing and education. You are responsible for complying with local laws and regulations.

## License
MIT License. See `LICENSE`.

## Contributing
See `CONTRIBUTING.md` for guidelines. Bug reports and small fixes are welcome.
