use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use hns_resolver::backend::{Backend, Doh, PlainDns, StaticBackend};
use hns_resolver::pins::PinStore;
use hns_resolver::resolver::{Policy, ResolveError, Resolver};
use hns_resolver::{didkey, name, record};

mod agent;

const DEFAULT_DOH: &str = "https://hnsdoh.com/dns-query";

const USAGE: &str = "\
hns-resolver - resolve HNS names to DIDs (prototype)

USAGE:
  hns-resolver resolve <name> [options]
  hns-resolver keygen --out <file>
  hns-resolver sign --key <file> --name <name> --seq <n> [--cap <cid>] [--exp <unix>]

  hns-resolver agent-request --key <agent> --owner <DID> --name <agent.sld.tld> --seq <n> --exp <unix>
  hns-resolver delegate --key <owner> --name <agent.sld.tld> --request <request>
  hns-resolver revoke --key <owner> --name <agent.sld.tld> --seq <n>
  hns-resolver resolve-agent <agent.sld.tld> --owner <DID> [--dns addr | --doh url | --static file] [--pins file]

resolve options:
  --doh <https-url>          DoH endpoint (default: https://hnsdoh.com/dns-query)
  --dns <host:port>          plain DNS server (UDP, TCP on truncation), e.g. a local HNS resolver
  --static <file.json>       offline zone data: {\"dns.name\": [\"txt\", ...]}
  --pins <file>              pin store (default: ~/.config/hns-resolver/pins.json)
  --expected-did <DID>       require this signed DID before updating pins
  --require-signed <zone>    require signed records under zone (repeatable)
  --require-signed-all       require signed records for every name
  --repin                    forget the existing pin for this name first
  --no-save                  do not write the pin store
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("resolve") => cmd_resolve(&args[1..], false),
        Some("resolve-agent") => cmd_resolve(&args[1..], true),
        Some(cmd @ ("agent-request" | "delegate" | "revoke")) => agent::issue(cmd, &args[1..]),
        Some("keygen") => cmd_keygen(&args[1..]),
        Some("sign") => cmd_sign(&args[1..]),
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(64);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("error: {msg}");
            ExitCode::from(code)
        }
    }
}

type CmdResult = Result<(), (u8, String)>;

struct Flags {
    positional: Vec<String>,
    values: Vec<(String, String)>,
    switches: Vec<String>,
}

impl Flags {
    fn parse(
        args: &[String],
        switch_names: &[&str],
        allowed: &[&str],
        count: usize,
    ) -> Result<Self, (u8, String)> {
        let mut f = Flags {
            positional: vec![],
            values: vec![],
            switches: vec![],
        };
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if let Some(key) = a.strip_prefix("--") {
                if switch_names.contains(&key) {
                    f.switches.push(key.to_string());
                } else {
                    if !allowed.contains(&key) || (key != "require-signed" && f.one(key).is_some()) {
                        return Err((64, format!("unknown or duplicate option --{key}")));
                    }
                    let v = it
                        .next()
                        .filter(|v| !v.starts_with("--"))
                        .ok_or((64, format!("--{key} needs a value")))?;
                    f.values.push((key.to_string(), v.clone()));
                }
            } else {
                f.positional.push(a.clone());
            }
        }
        if f.positional.len() != count {
            return Err((64, "wrong number of positional arguments".into()));
        }
        Ok(f)
    }
    fn one(&self, key: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    fn all(&self, key: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .collect()
    }
    fn has(&self, s: &str) -> bool {
        self.switches.iter().any(|x| x == s)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn default_pins_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("hns-resolver").join("pins.json")
}

fn cmd_resolve(args: &[String], agent: bool) -> CmdResult {
    let f = if agent {
        let f = Flags::parse(args, &[], &["dns", "doh", "static", "pins", "owner"], 1)?;
        if f.one("owner").is_none() {
            return Err((64, "--owner DID required".into()));
        }
        f
    } else {
        Flags::parse(
            args,
            &["require-signed-all", "repin", "no-save"],
            &["dns", "doh", "static", "pins", "expected-did", "require-signed"],
            1,
        )?
    };
    if ["dns", "doh", "static"]
        .iter()
        .filter(|k| f.one(k).is_some())
        .count()
        > 1
    {
        return Err((64, "choose only one DNS backend".into()));
    }
    let input = f.positional.first().ok_or((64, "missing <name>".to_string()))?;
    let pins_path = f.one("pins").map(PathBuf::from).unwrap_or_else(default_pins_path);
    let _guard = if f.has("no-save") {
        None
    } else {
        Some(PinStore::lock(&pins_path).map_err(|e| (1, format!("locking pins: {e}")))?)
    };
    let pins = PinStore::load(&pins_path).map_err(|e| (1, format!("reading pins: {e}")))?;

    let zones: Vec<String> = f
        .all("require-signed")
        .iter()
        .map(|z| name::normalize(z).map_err(|e| (64u8, format!("--require-signed: {e}"))))
        .collect::<Result<_, _>>()?;
    let policy = Policy {
        require_signed_zones: zones,
        require_signed_all: f.has("require-signed-all") || f.one("expected-did").is_some(),
    };

    if let Some(path) = f.one("static") {
        let text = std::fs::read_to_string(path).map_err(|e| (1, format!("{path}: {e}")))?;
        let backend = StaticBackend::from_json(&text).map_err(|e| (1, format!("{path}: {e}")))?;
        run(Resolver::new(backend, policy, pins), input, &f, &pins_path)
    } else if let Some(server) = f.one("dns") {
        let backend = PlainDns::new(server).map_err(|e| (1, e.to_string()))?;
        run(Resolver::new(backend, policy, pins), input, &f, &pins_path)
    } else {
        let backend = Doh::new(f.one("doh").unwrap_or(DEFAULT_DOH)).map_err(|e| (1, e.to_string()))?;
        run(Resolver::new(backend, policy, pins), input, &f, &pins_path)
    }
}

fn run<B: Backend>(mut r: Resolver<B>, input: &str, f: &Flags, pins_path: &Path) -> CmdResult {
    if f.has("repin") {
        r.unpin(input);
    }
    let save = |pins: &PinStore| {
        pins.save(pins_path)
            .map_err(|e| (1, format!("writing pins: {e}")))
    };
    let result = if let Some(owner) = f.one("owner") {
        let mut verified = false;
        let result = agent::resolve(&mut r, input, owner, now(), &mut verified);
        if verified {
            save(&r.pins)?;
        }
        result?
    } else {
        let resolution = match r.resolve(input, now()) {
            // An expired record may have advanced its pin. After --repin the old pin is
            // gone from memory, so saving here would drop it without a replacement.
            Err(e @ ResolveError::Expired) if !f.has("no-save") && !f.has("repin") => {
                save(&r.pins)?;
                return Err(resolve_error(e));
            }
            other => other.map_err(resolve_error)?,
        };
        if f.one("expected-did").is_some_and(|did| did != resolution.did) {
            return Err((2, "unexpected DID".into()));
        }
        if !f.has("no-save") {
            save(&r.pins)?;
        }
        serde_json::to_value(resolution).map_err(|e| (1, e.to_string()))?
    };
    println!("{result:#}");
    if result["status"] == "revoked" {
        return Err((2, "agent revoked".into()));
    }
    Ok(())
}

/// 2 = rejected by a trust rule; 3 = not found; 1 = everything else
fn resolve_error(e: ResolveError) -> (u8, String) {
    let code = match e {
        ResolveError::NotFound(_) => 3,
        ResolveError::Backend(_) | ResolveError::InvalidName(_) => 1,
        _ => 2,
    };
    (code, e.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn cmd_keygen(args: &[String]) -> CmdResult {
    let f = Flags::parse(args, &[], &["out"], 0)?;
    let out = f.one("out").ok_or((64, "--out <file> required".to_string()))?;
    use rand_core::RngCore;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rand_core::OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|e| (1, format!("generating key: {e}")))?;
    let sk = SigningKey::from_bytes(&seed);

    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(out)
        .map_err(|e| (1, format!("{out}: {e} (refusing to overwrite)")))?;
    writeln!(file, "{}", hex(&sk.to_bytes())).map_err(|e| (1, e.to_string()))?;
    println!("{}", didkey::encode(&sk.verifying_key()));
    eprintln!("secret key written to {out} (mode 0600). Back it up; anyone with it can sign as this DID.");
    Ok(())
}

fn load_key(key_path: &str) -> Result<SigningKey, (u8, String)> {
    let text = zeroize::Zeroizing::new(
        std::fs::read_to_string(key_path).map_err(|e| (1, format!("{key_path}: {e}")))?,
    );
    let seed =
        zeroize::Zeroizing::new(unhex(&text).ok_or((1, "key file must hold 64 hex chars".to_string()))?);
    Ok(SigningKey::from_bytes(&seed))
}

fn cmd_sign(args: &[String]) -> CmdResult {
    let f = Flags::parse(args, &[], &["key", "name", "seq", "cap", "exp"], 0)?;
    let key_path = f.one("key").ok_or((64, "--key <file> required".to_string()))?;
    let n = f.one("name").ok_or((64, "--name required".to_string()))?;
    let seq: u64 = f
        .one("seq")
        .ok_or((64, "--seq required".to_string()))?
        .parse()
        .map_err(|_| (64, "--seq must be an integer".to_string()))?;
    let exp = f
        .one("exp")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| (64u8, "--exp must be unix seconds".to_string()))
        })
        .transpose()?;
    let cap = f.one("cap");
    let name = name::normalize(n).map_err(|e| (64, e.to_string()))?;

    let sk = load_key(key_path)?;
    let txt = record::format_signed(&name, &sk, seq, cap, exp);
    println!("{txt}");
    eprintln!("publish as a TXT record at '_elastos.{name}' (or at '{name}' for an apex-only name).");
    eprintln!(
        "if the TXT is longer than 255 bytes, split it into several quoted strings; they are concatenated."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_options_fail_before_io() {
        for args in [
            "bob --require-sign elastos",
            "bob --dns local --static file",
            "bob --pins --require-signed-all",
            "bob --pins a --pins b",
            "bob extra",
        ] {
            let args: Vec<_> = args.split_whitespace().map(String::from).collect();
            assert_eq!(cmd_resolve(&args, false).unwrap_err().0, 64);
        }
    }

    #[test]
    fn expired_record_updates_the_saved_pin() {
        let dir = std::env::temp_dir().join(format!("hns-expired-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (zone, pins) = (dir.join("zone.json"), dir.join("pins.json"));
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let resolve = |seq, exp, extra: &[&str]| {
            let txt = record::format_signed("bob", &key, seq, None, exp);
            std::fs::write(&zone, serde_json::json!({"_elastos.bob": [txt]}).to_string()).unwrap();
            let mut args = vec!["bob".into(), "--static".into(), zone.display().to_string()];
            args.extend(["--pins".into(), pins.display().to_string()]);
            args.extend(extra.iter().map(|s| s.to_string()));
            cmd_resolve(&args, false).map_err(|e| e.0)
        };
        let seq = || PinStore::load(&pins).unwrap().pins["bob"].seq;

        assert_eq!(resolve(1, None, &[]), Ok(()));
        assert_eq!(resolve(2, Some(1), &["--no-save"]), Err(2));
        assert_eq!(seq(), Some(1));
        // A failed --repin must keep the old pin on disk.
        assert_eq!(resolve(2, Some(1), &["--repin"]), Err(2));
        assert_eq!(seq(), Some(1));
        assert_eq!(resolve(2, Some(1), &[]), Err(2));
        assert_eq!(seq(), Some(2));
        assert_eq!(resolve(1, None, &[]), Err(2));
        assert_eq!(resolve(3, None, &[]), Ok(()));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
