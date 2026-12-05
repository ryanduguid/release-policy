// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use clap::Subcommand;
use release_policy::{Result, common::print, gates};
use std::path::Path;

/// The local gates of scripts/gates.sh, with the shell functions' arguments.
#[derive(Subcommand)]
pub(super) enum Gate {
    /// gate_tag_format: TAG is the canonical tag for TAG_PREFIX
    TagFormat {
        #[arg(allow_hyphen_values = true)]
        tag: String,
        #[arg(default_value = "")]
        tag_prefix: String,
    },
    /// gate_component_identity: a nested release's directory, prefix and identity agree
    ComponentIdentity {
        source_directory: String,
        tag_prefix: String,
        #[arg(allow_hyphen_values = true)]
        release_identity: String,
        identity_label: String,
    },
    /// gate_annotated_tag: refs/tags/TAG is an annotated tag object
    AnnotatedTag {
        #[arg(allow_hyphen_values = true)]
        tag: String,
    },
    /// gate_tag_commit_matches: TAG points at EXPECTED
    TagCommitMatches {
        #[arg(allow_hyphen_values = true)]
        tag: String,
        expected: String,
    },
    /// gate_notes_header: RELEASE_NOTES.md starts with "# VERSION_TAG"
    NotesHeader {
        #[arg(allow_hyphen_values = true)]
        version_tag: String,
        #[arg(default_value = ".")]
        source_directory: String,
    },
    /// gate_clean_tree: no tracked file differs from HEAD
    CleanTree,
    /// derive_archive_metadata: print the artifact stem and the version file's version
    ArchiveMetadata {
        #[arg(allow_hyphen_values = true)]
        artifact_stem: String,
        version_file: String,
        #[arg(default_value = ".")]
        source_directory: String,
    },
}

impl Gate {
    /// Each failure is the shell gate's stderr text and exit status 1.
    pub(super) fn execute(self, cwd: &Path) -> i32 {
        let result: Result<String> = match self {
            Self::TagFormat { tag, tag_prefix } => {
                gates::tag_format(&tag, &tag_prefix).map(|()| String::new())
            }
            Self::ComponentIdentity {
                source_directory,
                tag_prefix,
                release_identity,
                identity_label,
            } => gates::component_identity(
                &source_directory,
                &tag_prefix,
                &release_identity,
                &identity_label,
            )
            .map(|()| String::new()),
            Self::AnnotatedTag { tag } => gates::annotated_tag(&tag).map(|()| String::new()),
            Self::TagCommitMatches { tag, expected } => {
                gates::tag_commit_matches(&tag, &expected).map(|()| String::new())
            }
            Self::NotesHeader {
                version_tag,
                source_directory,
            } => gates::notes_header(&version_tag, &source_directory).map(|()| String::new()),
            Self::CleanTree => gates::clean_tree().map(|()| String::new()),
            Self::ArchiveMetadata {
                artifact_stem,
                version_file,
                source_directory,
            } => gates::archive_metadata(cwd, &artifact_stem, &version_file, &source_directory)
                .map(|lines| format!("{lines}\n")),
        };
        match result {
            Ok(text) => {
                print(&text, false);
                0
            }
            Err(error) => {
                print(&format!("{error}\n"), true);
                1
            }
        }
    }
}
