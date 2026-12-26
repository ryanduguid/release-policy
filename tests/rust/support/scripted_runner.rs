// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

type Responder = Box<dyn FnMut(&Path, &str, &[&str]) -> AuditResult<CmdOutput>>;

struct ScriptedRunner {
    calls: Vec<(PathBuf, String, Vec<String>)>,
    responder: Responder,
}

impl ScriptedRunner {
    fn new(
        responder: impl FnMut(&Path, &str, &[&str]) -> AuditResult<CmdOutput> + 'static,
    ) -> Self {
        Self {
            calls: Vec::new(),
            responder: Box::new(responder),
        }
    }
}

impl CommandRunner for ScriptedRunner {
    fn run(&mut self, cwd: &Path, program: &OsStr, args: &[&OsStr]) -> AuditResult<CmdOutput> {
        let prog = program.to_string_lossy().into_owned();
        let owned: Vec<String> = args
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        self.calls
            .push((cwd.to_path_buf(), prog.clone(), owned.clone()));
        (self.responder)(cwd, &prog, &refs)
    }
}
