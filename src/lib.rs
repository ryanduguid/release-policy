// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Release policy contracts, ported from the pinned Python tooling.
pub mod archives;
pub mod attribution;
pub mod audit;
pub mod binary_release;
pub mod check_canaries;
pub mod check_docs_policy;
mod check_docs_policy_audit;
mod check_docs_policy_io;
mod check_docs_policy_md;
pub mod check_gates;
pub mod check_reviews;
pub mod commit_msg;
pub mod common;
pub mod egress;
pub mod fuzz;
pub mod gates;
pub mod gates_github;
pub mod gates_release;
pub mod git_revision;
pub mod init;
pub mod llms;
pub mod pin_families;
pub mod pr_review;
pub mod publish;
pub mod py;
pub mod pyjson;
mod pyunicode;
mod pyunicodedata;
pub mod release;
pub mod repin;
pub mod repin_issue;
pub mod required_checks;
pub mod skill_bundle;
pub mod verify_crate;
pub mod verify_pypi;
pub mod verify_skills;

pub type Result<T> = std::result::Result<T, String>;
