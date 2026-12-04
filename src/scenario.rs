//! `run <file.toml>`: the same options as the CLI flags, in a file you can commit.
use crate::{Persona, proxy::Opts};
use serde::Deserialize;

fn listen() -> String {
    "127.0.0.1:4433".into()
}
fn mtu() -> usize {
    1460
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Scenario {
    Serve {
        #[serde(default = "listen")]
        listen: String,
        persona: Persona,
        #[serde(default = "mtu")]
        first_segment_bytes: usize,
        #[serde(default)]
        json: bool,
    },
    Proxy(Opts),
    Quic {
        #[serde(default = "listen")]
        listen: String,
        persona: crate::quic::QuicPersona,
        #[serde(default)]
        json: bool,
    },
}

pub fn load(path: &std::path::Path) -> Result<Scenario, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shipped_scenario_parses() {
        let mut n = 0;
        for f in std::fs::read_dir("scenarios").unwrap() {
            let p = f.unwrap().path();
            if p.extension().is_some_and(|e| e == "toml") {
                load(&p).unwrap();
                n += 1;
            }
        }
        assert!(n >= 5);
    }

    #[test]
    fn typos_are_rejected() {
        assert!(
            toml::from_str::<Scenario>("mode = \"serve\"\npersona = \"sink\"\nlisen = \"x\"")
                .is_err()
        );
        assert!(toml::from_str::<Scenario>("mode = \"serve\"\npersona = \"nope\"").is_err());
    }
}
