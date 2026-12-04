//! Minimal argument parsing: `--flag value` pairs (a flag may repeat), `--switch` without a
//! value for the names in `switches`, and positional arguments.

use std::collections::BTreeMap;

/// Parsed arguments.
pub(crate) struct Args {
    flags: BTreeMap<String, Vec<String>>,
    pub(crate) positional: Vec<String>,
}

impl Args {
    pub(crate) fn parse(raw: &[String], switches: &[&str]) -> Result<Self, String> {
        let mut flags: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut positional = Vec::new();
        let mut it = raw.iter();
        while let Some(a) = it.next() {
            if let Some(name) = a.strip_prefix("--") {
                if switches.contains(&name) {
                    flags
                        .entry(name.to_owned())
                        .or_default()
                        .push(String::new());
                } else {
                    let v = it.next().ok_or(format!("--{name} needs a value"))?;
                    flags.entry(name.to_owned()).or_default().push(v.clone());
                }
            } else {
                positional.push(a.clone());
            }
        }
        Ok(Self { flags, positional })
    }

    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.flags
            .get(name)
            .and_then(|v| v.last())
            .map(String::as_str)
    }

    pub(crate) fn req(&self, name: &str) -> Result<&str, String> {
        self.get(name).ok_or(format!("missing --{name}"))
    }

    pub(crate) fn all(&self, name: &str) -> &[String] {
        self.flags.get(name).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }

    pub(crate) fn num<T: std::str::FromStr>(&self, name: &str) -> Result<T, String> {
        self.req(name)?
            .parse()
            .map_err(|_| format!("--{name}: not a number"))
    }

    pub(crate) fn num_or<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        if self.has(name) {
            self.num(name)
        } else {
            Ok(default)
        }
    }
}
