// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use clap::Args;
use release_policy::common::{REPOSITORY, full, print};
use release_policy::llms;
use std::path::{Path, PathBuf};

#[derive(Args)]
pub(super) struct LlmsArgs {
    /// A checkout file of `key: value` lines; each value must appear in llms.txt as whole words
    #[arg(long)]
    facts: Option<PathBuf>,
    /// This repository as OWNER/NAME: its GitHub blob and tree links must name paths in the checkout
    #[arg(long, value_parser = owner_name)]
    repository: Option<String>,
}

fn owner_name(value: &str) -> Result<String, String> {
    if full(REPOSITORY, value) {
        Ok(value.into())
    } else {
        Err("expected OWNER/NAME".into())
    }
}

impl LlmsArgs {
    /// Checks `root/llms.txt`: 0 when every rule holds, 1 with one line on
    /// standard error for each failure.
    pub(super) fn execute(self, root: &Path) -> i32 {
        match llms::check_checkout(root, self.facts.as_deref(), self.repository.as_deref()) {
            Ok(failures) if failures.is_empty() => {
                print("llms.txt: every rule holds\n", false);
                0
            }
            Ok(failures) => {
                print(&format!("{}\n", failures.join("\n")), true);
                1
            }
            Err(error) => {
                print(&format!("release-policy: {error}\n"), true);
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(llms: &str, facts: Option<&str>) -> i32 {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("llms.txt"), llms).unwrap();
        if let Some(facts) = facts {
            std::fs::write(root.path().join("facts.txt"), facts).unwrap();
        }
        LlmsArgs {
            facts: facts.map(|_| "facts.txt".into()),
            repository: None,
        }
        .execute(root.path())
    }

    #[test]
    fn exit_status_follows_the_rules() {
        assert_eq!(run("# T\n\n> Summary.\n", Some("name: T")), 0);
        assert_eq!(run("No heading\n", None), 1);
        assert_eq!(run("# T\n\n> Summary.\n", Some("name: U")), 1);
    }

    #[test]
    fn an_unreadable_file_exits_one() {
        let root = tempfile::tempdir().unwrap();
        let args = LlmsArgs {
            facts: None,
            repository: None,
        };
        assert_eq!(args.execute(root.path()), 1);
    }

    #[test]
    fn the_repository_is_owner_slash_name() {
        assert_eq!(owner_name("o/n"), Ok("o/n".into()));
        for value in ["", "o", "o/n/x", "https://github.com/o/n"] {
            assert_eq!(owner_name(value), Err("expected OWNER/NAME".into()));
        }
    }
}
