# SigmaOS-wpa-supplicant

SigmaOS Wi-Fi supplicant integration — WPA/WPA2/WPA3 client management (Networking).

- **Category:** Networking
- **Engine:** wireless_daemon
- **Language:** Rust

## Build & Test

```sh
cargo build
cargo test
```

Part of the SigmaOS multi-repository component ecosystem.

## Usage

```bash
sigmaos-wpa-supplicant --help    # status | scan | scan-results | connect <ssid> | disconnect | reconfigure | list | raw
```

## Commands

`status | scan | scan-results | connect <ssid> | disconnect | reconfigure | list | raw`

## See Also

- [SigmaOS-wifi](https://github.com/AaryanSinghChauhan09/SigmaOS-wifi) — Wi-Fi management- [SigmaOS-network-manager](https://github.com/AaryanSinghChauhan09/SigmaOS-network-manager) — network config
