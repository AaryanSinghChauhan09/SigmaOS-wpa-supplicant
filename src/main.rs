#![forbid(unsafe_code)]
//! sigmaos-wpa-supplicant — wpa_supplicant control via wpa_cli.

use std::env;
use std::path::PathBuf;
use std::process::{exit, Command};

fn which(prog: &str) -> Option<PathBuf> {
    for dir in env::split_paths(&env::var_os("PATH")?) {
        let cand = dir.join(prog);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn cli(args: &[String]) -> i32 {
    let Some(p) = which("wpa_cli") else {
        eprintln!("sigmaos-wpa-supplicant: wpa_cli not found");
        return 1;
    };
    match Command::new(&p).args(args).status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("sigmaos-wpa-supplicant: failed to run wpa_cli: {e}");
            1
        }
    }
}

fn usage() -> ! {
    eprintln!("usage: sigmaos-wpa-supplicant <command> [args]");
    eprintln!("commands:");
    eprintln!("  status                 connection status");
    eprintln!("  scan                   scan for networks");
    eprintln!("  scan-results           show last scan results");
    eprintln!("  connect <ssid> [psk]   connect (open net if no psk)");
    eprintln!("  disconnect");
    eprintln!("  reconfigure            reload config");
    eprintln!("  raw <cmd> [args]       raw wpa_cli passthrough");
    exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let code = match args[0].as_str() {
        "status" => cli(&["status".into()]),
        "scan" => cli(&["scan".into()]),
        "scan-results" => cli(&["scan_results".into()]),
        "connect" => {
            let Some(ssid) = args.get(1) else {
                eprintln!("sigmaos-wpa-supplicant: missing ssid");
                exit(2);
            };
            // find the network id for this ssid via list_networks
            let Some(wpa_cli) = which("wpa_cli") else {
                eprintln!("sigmaos-wpa-supplicant: wpa_cli not found");
                exit(1);
            };
            let out = Command::new(wpa_cli).arg("list_networks").output();
            let id = out.ok().and_then(|o| {
                String::from_utf8_lossy(&o.stdout).lines().find_map(|l| {
                    let (nid, flags_ssid) = l.split_once('\t')?;

                    let ssid_part = flags_ssid.rsplit('\t').next().unwrap_or(flags_ssid);
                    (ssid_part == ssid).then(|| nid.to_string())
                })
            });
            match id {
                Some(nid) => cli(&["select_network".into(), nid]),
                None => {
                    eprintln!("sigmaos-wpa-supplicant: no saved network '{ssid}'; use raw wpa_cli to add one");
                    1
                }
            }
        }
        "list" => cli(&["list_networks".into()]),
        "disconnect" => cli(&["disconnect".into()]),
        "reconfigure" => cli(&["reconfigure".into()]),
        "raw" => cli(&args[1..]),
        other => {
            eprintln!("sigmaos-wpa-supplicant: unknown command: {other}");
            usage();
        }
    };
    exit(code);
}
