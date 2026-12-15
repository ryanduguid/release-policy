// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use clap::{Args, Subcommand};
use release_policy::{Result, common::*, release::*};

use crate::cli_checks;

#[derive(Subcommand)]
pub(super) enum Release {
    Tag {
        #[arg(long, allow_hyphen_values = true)]
        tag: String,
        #[arg(long)]
        tag_prefix: String,
        #[arg(long, default_value="json", value_parser=["json","lines"])]
        format: String,
    },
    ValidateInputs {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        source_directory: String,
        #[arg(long)]
        tag_prefix: String,
        #[arg(long, default_value="json", value_parser=["json","lines"])]
        format: String,
    },
    Metadata {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long, value_parser=["pyproject","python-literal"])]
        version_parser: String,
        #[arg(long)]
        version_file: String,
        #[arg(long, default_value="json", value_parser=["json","lines"])]
        format: String,
    },
    CreateCandidate(CandidateArgs),
    VerifyCandidate(CandidateArgs),
}

#[derive(Args)]
pub(super) struct CandidateArgs {
    #[arg(long)]
    directory: PathBuf,
    #[arg(long)]
    stem: String,
    #[arg(long)]
    version: String,
    #[arg(long)]
    tag: String,
    #[arg(long)]
    repository: String,
    #[arg(long)]
    commit: String,
    #[arg(long)]
    policy_sha: String,
    #[arg(long, value_parser = cli_checks::py_int, allow_hyphen_values = true)]
    run_id: num_bigint::BigInt,
    #[arg(long, value_parser = cli_checks::py_int, allow_hyphen_values = true)]
    run_attempt: num_bigint::BigInt,
}

impl CandidateArgs {
    fn context(&self) -> CandidateContext {
        CandidateContext {
            stem: self.stem.clone(),
            version: self.version.clone(),
            tag: self.tag.clone(),
            repository: self.repository.clone(),
            commit: self.commit.clone(),
            policy_sha: self.policy_sha.clone(),
            run_id: self.run_id.clone(),
            run_attempt: self.run_attempt.clone(),
        }
    }
}

fn output(value: &serde_json::Value, lines: &[&str], format: &str) {
    let text = if format == "lines" {
        lines.join("\n")
    } else {
        dumps(value)
    };
    print(&format!("{text}\n"), false);
}

fn run_tag(tag: &str, tag_prefix: &str, format: &str) -> Result<()> {
    let t = parse_release_tag(tag, tag_prefix)?;
    output(
        &serde_json::json!({
            "artifact_tag": t.artifact_tag,
            "full_tag": t.full_tag,
            "tag_prefix": t.tag_prefix,
            "version": t.version,
            "version_tag": t.version_tag,
        }),
        &[&t.version, &t.version_tag, &t.full_tag, &t.artifact_tag],
        format,
    );
    Ok(())
}

pub(super) fn run(command: Release) -> Result<()> {
    match command {
        Release::Tag {
            tag,
            tag_prefix,
            format,
        } => run_tag(&tag, &tag_prefix, &format)?,
        Release::ValidateInputs {
            root,
            source_directory,
            tag_prefix,
            format,
        } => {
            let directory = validate_source_directory(&root, &source_directory)?;
            validate_tag_prefix(&tag_prefix)?;
            output(
                &serde_json::json!({"source_directory": directory, "tag_prefix": tag_prefix}),
                &[&directory, &tag_prefix],
                &format,
            );
        }
        Release::Metadata {
            root,
            version_parser,
            version_file,
            format,
        } => {
            let v = derive_metadata(&root, &version_parser, &version_file)?;
            output(
                &v,
                &[v["stem"].as_str().unwrap(), v["version"].as_str().unwrap()],
                &format,
            );
        }
        Release::CreateCandidate(a) => {
            write_candidate_inventory(&a.directory, &a.context())?;
        }
        Release::VerifyCandidate(a) => {
            verify_candidate_inventory(&a.directory, &a.context())?;
        }
    }
    Ok(())
}
