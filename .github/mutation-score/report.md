# Mutation score (llms.txt validation)

Measured locally on 2026-12-13 UTC at [23626bcc2a995a4dd736f87e1db71b93a583d494](https://github.com/ryanduguid/release-policy/commit/23626bcc2a995a4dd736f87e1db71b93a583d494) · [src/llms.rs](https://github.com/ryanduguid/release-policy/blob/23626bcc2a995a4dd736f87e1db71b93a583d494/src/llms.rs).

**90.4%** from 170 caught, 5 missed and 13 timed out. Excluded for compilation errors in the mutated source · 2.

Selected tests passed in both the clean run and the baseline · 28.

| Mutation | Outcome |
| --- | --- |
| `src/llms.rs:17:30: replace << with >>` | CaughtMutant |
| `src/llms.rs:28:5: replace read_text -> Result<String> with Ok(String::new())` | CaughtMutant |
| `src/llms.rs:28:5: replace read_text -> Result<String> with Ok("xyzzy".into())` | CaughtMutant |
| `src/llms.rs:30:46: replace + with - in read_text` | CaughtMutant |
| `src/llms.rs:30:46: replace + with * in read_text` | CaughtMutant |
| `src/llms.rs:32:27: replace > with == in read_text` | CaughtMutant |
| `src/llms.rs:32:27: replace > with < in read_text` | Unviable |
| `src/llms.rs:32:27: replace > with >= in read_text` | CaughtMutant |
| `src/llms.rs:47:5: replace read_checkout_file -> Result<String> with Ok(String::new())` | CaughtMutant |
| `src/llms.rs:47:5: replace read_checkout_file -> Result<String> with Ok("xyzzy".into())` | CaughtMutant |
| `src/llms.rs:48:27: replace match guard path.is_file() with true in read_checkout_file` | CaughtMutant |
| `src/llms.rs:48:27: replace match guard path.is_file() with false in read_checkout_file` | CaughtMutant |
| `src/llms.rs:61:5: replace locate -> std::result::Result<Option<PathBuf>, &'static str> with Ok(None)` | CaughtMutant |
| `src/llms.rs:61:5: replace locate -> std::result::Result<Option<PathBuf>, &'static str> with Ok(Some(Default::default()))` | CaughtMutant |
| `src/llms.rs:63:47: delete ! in locate` | CaughtMutant |
| `src/llms.rs:66:26: replace match guard entry.file_type().is_symlink() with true in locate` | CaughtMutant |
| `src/llms.rs:66:26: replace match guard entry.file_type().is_symlink() with false in locate` | CaughtMutant |
| `src/llms.rs:78:5: replace checkout_relative -> std::result::Result<String, &'static str> with Ok(String::new())` | CaughtMutant |
| `src/llms.rs:78:5: replace checkout_relative -> std::result::Result<String, &'static str> with Ok("xyzzy".into())` | CaughtMutant |
| `src/llms.rs:79:44: replace \|\| with && in checkout_relative` | CaughtMutant |
| `src/llms.rs:79:49: replace == with != in checkout_relative` | CaughtMutant |
| `src/llms.rs:82:60: replace \|\| with && in checkout_relative` | CaughtMutant |
| `src/llms.rs:82:30: replace \|\| with && in checkout_relative` | CaughtMutant |
| `src/llms.rs:82:89: replace == with != in checkout_relative` | CaughtMutant |
| `src/llms.rs:91:5: replace percent_decoded -> Option<String> with None` | CaughtMutant |
| `src/llms.rs:91:5: replace percent_decoded -> Option<String> with Some(String::new())` | CaughtMutant |
| `src/llms.rs:91:5: replace percent_decoded -> Option<String> with Some("xyzzy".into())` | CaughtMutant |
| `src/llms.rs:94:14: replace < with == in percent_decoded` | CaughtMutant |
| `src/llms.rs:94:14: replace < with > in percent_decoded` | CaughtMutant |
| `src/llms.rs:94:14: replace < with <= in percent_decoded` | CaughtMutant |
| `src/llms.rs:95:22: replace == with != in percent_decoded` | CaughtMutant |
| `src/llms.rs:96:36: replace + with - in percent_decoded` | CaughtMutant |
| `src/llms.rs:96:36: replace + with * in percent_decoded` | CaughtMutant |
| `src/llms.rs:96:44: replace + with - in percent_decoded` | CaughtMutant |
| `src/llms.rs:96:44: replace + with * in percent_decoded` | CaughtMutant |
| `src/llms.rs:97:16: delete ! in percent_decoded` | CaughtMutant |
| `src/llms.rs:101:16: replace += with -= in percent_decoded` | Timeout |
| `src/llms.rs:101:16: replace += with *= in percent_decoded` | Timeout |
| `src/llms.rs:104:16: replace += with -= in percent_decoded` | CaughtMutant |
| `src/llms.rs:104:16: replace += with *= in percent_decoded` | Timeout |
| `src/llms.rs:114:5: replace shown -> String with String::new()` | CaughtMutant |
| `src/llms.rs:114:5: replace shown -> String with "xyzzy".into()` | CaughtMutant |
| `src/llms.rs:137:5: replace check_checkout -> Result<Vec<String>> with Ok(vec![])` | CaughtMutant |
| `src/llms.rs:137:5: replace check_checkout -> Result<Vec<String>> with Ok(vec![String::new()])` | CaughtMutant |
| `src/llms.rs:137:5: replace check_checkout -> Result<Vec<String>> with Ok(vec!["xyzzy".into()])` | CaughtMutant |
| `src/llms.rs:156:5: replace check -> Vec<String> with vec![]` | CaughtMutant |
| `src/llms.rs:156:5: replace check -> Vec<String> with vec![String::new()]` | CaughtMutant |
| `src/llms.rs:156:5: replace check -> Vec<String> with vec!["xyzzy".into()]` | CaughtMutant |
| `src/llms.rs:164:5: replace content -> Vec<(usize, &str)> with vec![]` | CaughtMutant |
| `src/llms.rs:164:5: replace content -> Vec<(usize, &str)> with vec![(0, "")]` | CaughtMutant |
| `src/llms.rs:164:5: replace content -> Vec<(usize, &str)> with vec![(0, "xyzzy")]` | CaughtMutant |
| `src/llms.rs:164:5: replace content -> Vec<(usize, &str)> with vec![(1, "")]` | CaughtMutant |
| `src/llms.rs:164:5: replace content -> Vec<(usize, &str)> with vec![(1, "xyzzy")]` | CaughtMutant |
| `src/llms.rs:169:20: replace ^= with \|= in content` | CaughtMutant |
| `src/llms.rs:169:20: replace ^= with &= in content` | CaughtMutant |
| `src/llms.rs:170:31: replace && with \|\| in content` | CaughtMutant |
| `src/llms.rs:170:21: replace && with \|\| in content` | CaughtMutant |
| `src/llms.rs:170:13: delete ! in content` | CaughtMutant |
| `src/llms.rs:170:24: delete ! in content` | CaughtMutant |
| `src/llms.rs:170:34: delete ! in content` | CaughtMutant |
| `src/llms.rs:177:5: replace layout_failures -> Vec<String> with vec![]` | CaughtMutant |
| `src/llms.rs:177:5: replace layout_failures -> Vec<String> with vec![String::new()]` | CaughtMutant |
| `src/llms.rs:177:5: replace layout_failures -> Vec<String> with vec!["xyzzy".into()]` | CaughtMutant |
| `src/llms.rs:182:9: delete match arm Some((1, title)) in layout_failures` | CaughtMutant |
| `src/llms.rs:213:5: replace link_failures -> Vec<String> with vec![]` | CaughtMutant |
| `src/llms.rs:213:5: replace link_failures -> Vec<String> with vec![String::new()]` | CaughtMutant |
| `src/llms.rs:213:5: replace link_failures -> Vec<String> with vec!["xyzzy".into()]` | CaughtMutant |
| `src/llms.rs:248:5: replace check_facts -> Vec<String> with vec![]` | CaughtMutant |
| `src/llms.rs:248:5: replace check_facts -> Vec<String> with vec![String::new()]` | CaughtMutant |
| `src/llms.rs:248:5: replace check_facts -> Vec<String> with vec!["xyzzy".into()]` | CaughtMutant |
| `src/llms.rs:253:16: delete ! in check_facts` | CaughtMutant |
| `src/llms.rs:260:27: replace \|\| with && in check_facts` | CaughtMutant |
| `src/llms.rs:266:30: replace == with != in check_facts` | CaughtMutant |
| `src/llms.rs:272:29: replace == with != in check_facts` | CaughtMutant |
| `src/llms.rs:276:23: delete ! in check_facts` | CaughtMutant |
| `src/llms.rs:292:5: replace visible -> String with String::new()` | CaughtMutant |
| `src/llms.rs:292:5: replace visible -> String with "xyzzy".into()` | CaughtMutant |
| `src/llms.rs:298:20: delete ! in visible` | CaughtMutant |
| `src/llms.rs:303:16: delete ! in visible` | CaughtMutant |
| `src/llms.rs:306:29: replace + with - in visible` | CaughtMutant |
| `src/llms.rs:306:29: replace + with * in visible` | CaughtMutant |
| `src/llms.rs:307:25: delete ! in visible` | CaughtMutant |
| `src/llms.rs:320:5: replace words -> String with String::new()` | CaughtMutant |
| `src/llms.rs:320:5: replace words -> String with "xyzzy".into()` | CaughtMutant |
| `src/llms.rs:326:13: replace && with \|\| in words` | CaughtMutant |
| `src/llms.rs:325:13: replace && with \|\| in words` | CaughtMutant |
| `src/llms.rs:324:13: replace && with \|\| in words` | CaughtMutant |
| `src/llms.rs:324:19: replace > with == in words` | CaughtMutant |
| `src/llms.rs:324:19: replace > with < in words` | CaughtMutant |
| `src/llms.rs:324:19: replace > with >= in words` | CaughtMutant |
| `src/llms.rs:325:25: replace - with + in words` | CaughtMutant |
| `src/llms.rs:325:25: replace - with / in words` | CaughtMutant |
| `src/llms.rs:326:29: replace + with - in words` | CaughtMutant |
| `src/llms.rs:326:29: replace + with * in words` | CaughtMutant |
| `src/llms.rs:327:32: replace \|\| with && in words` | CaughtMutant |
| `src/llms.rs:329:19: delete ! in words` | CaughtMutant |
| `src/llms.rs:333:8: delete ! in words` | CaughtMutant |
| `src/llms.rs:341:5: replace heading -> Option<(usize, &str)> with None` | CaughtMutant |
| `src/llms.rs:341:5: replace heading -> Option<(usize, &str)> with Some((0, ""))` | CaughtMutant |
| `src/llms.rs:341:5: replace heading -> Option<(usize, &str)> with Some((0, "xyzzy"))` | CaughtMutant |
| `src/llms.rs:341:5: replace heading -> Option<(usize, &str)> with Some((1, ""))` | CaughtMutant |
| `src/llms.rs:341:5: replace heading -> Option<(usize, &str)> with Some((1, "xyzzy"))` | CaughtMutant |
| `src/llms.rs:341:54: replace == with != in heading` | CaughtMutant |
| `src/llms.rs:343:16: replace && with \|\| in heading` | MissedMutant |
| `src/llms.rs:343:12: replace > with == in heading` | CaughtMutant |
| `src/llms.rs:343:12: replace > with < in heading` | CaughtMutant |
| `src/llms.rs:343:12: replace > with >= in heading` | MissedMutant |
| `src/llms.rs:343:36: replace \|\| with && in heading` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![], vec![])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![], vec![""])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![], vec!["xyzzy"])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("", "")], vec![])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("", "")], vec![""])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("", "")], vec!["xyzzy"])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("", "xyzzy")], vec![])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("", "xyzzy")], vec![""])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("", "xyzzy")], vec!["xyzzy"])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("xyzzy", "")], vec![])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("xyzzy", "")], vec![""])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("xyzzy", "")], vec!["xyzzy"])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("xyzzy", "xyzzy")], vec![])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("xyzzy", "xyzzy")], vec![""])` | CaughtMutant |
| `src/llms.rs:349:5: replace links -> (Vec<(&str, &str)>, Vec<&str>) with (vec![("xyzzy", "xyzzy")], vec!["xyzzy"])` | CaughtMutant |
| `src/llms.rs:352:14: replace < with == in links` | CaughtMutant |
| `src/llms.rs:352:14: replace < with > in links` | CaughtMutant |
| `src/llms.rs:352:14: replace < with <= in links` | CaughtMutant |
| `src/llms.rs:353:22: replace == with != in links` | CaughtMutant |
| `src/llms.rs:354:20: delete ! in links` | CaughtMutant |
| `src/llms.rs:355:19: delete ! in links` | CaughtMutant |
| `src/llms.rs:357:17: replace && with \|\| in links` | Unviable |
| `src/llms.rs:356:26: replace == with != in links` | CaughtMutant |
| `src/llms.rs:365:55: replace \|\| with && in links` | CaughtMutant |
| `src/llms.rs:366:53: replace + with - in links` | CaughtMutant |
| `src/llms.rs:366:53: replace + with * in links` | Timeout |
| `src/llms.rs:372:12: replace += with -= in links` | CaughtMutant |
| `src/llms.rs:372:12: replace += with *= in links` | Timeout |
| `src/llms.rs:380:5: replace partners -> Vec<Option<usize>> with vec![]` | CaughtMutant |
| `src/llms.rs:380:5: replace partners -> Vec<Option<usize>> with vec![None]` | CaughtMutant |
| `src/llms.rs:380:5: replace partners -> Vec<Option<usize>> with vec![Some(0)]` | CaughtMutant |
| `src/llms.rs:380:5: replace partners -> Vec<Option<usize>> with vec![Some(1)]` | CaughtMutant |
| `src/llms.rs:384:13: delete match arm b'[' in partners` | CaughtMutant |
| `src/llms.rs:388:13: delete match arm b'(' in partners` | CaughtMutant |
| `src/llms.rs:392:13: delete match arm b']' in partners` | CaughtMutant |
| `src/llms.rs:393:13: delete match arm b')' in partners` | CaughtMutant |
| `src/llms.rs:409:5: replace link_at -> Option<(&'a str, &'a str, usize)> with None` | CaughtMutant |
| `src/llms.rs:409:5: replace link_at -> Option<(&'a str, &'a str, usize)> with Some(("", "", 0))` | Timeout |
| `src/llms.rs:409:5: replace link_at -> Option<(&'a str, &'a str, usize)> with Some(("", "", 1))` | Timeout |
| `src/llms.rs:409:5: replace link_at -> Option<(&'a str, &'a str, usize)> with Some(("", "xyzzy", 0))` | Timeout |
| `src/llms.rs:409:5: replace link_at -> Option<(&'a str, &'a str, usize)> with Some(("", "xyzzy", 1))` | Timeout |
| `src/llms.rs:409:5: replace link_at -> Option<(&'a str, &'a str, usize)> with Some(("xyzzy", "", 0))` | Timeout |
| `src/llms.rs:409:5: replace link_at -> Option<(&'a str, &'a str, usize)> with Some(("xyzzy", "", 1))` | Timeout |
| `src/llms.rs:409:5: replace link_at -> Option<(&'a str, &'a str, usize)> with Some(("xyzzy", "xyzzy", 0))` | Timeout |
| `src/llms.rs:409:5: replace link_at -> Option<(&'a str, &'a str, usize)> with Some(("xyzzy", "xyzzy", 1))` | Timeout |
| `src/llms.rs:410:39: replace != with == in link_at` | CaughtMutant |
| `src/llms.rs:410:34: replace + with - in link_at` | CaughtMutant |
| `src/llms.rs:410:34: replace + with * in link_at` | CaughtMutant |
| `src/llms.rs:413:29: replace + with - in link_at` | CaughtMutant |
| `src/llms.rs:413:29: replace + with * in link_at` | CaughtMutant |
| `src/llms.rs:414:28: replace + with - in link_at` | CaughtMutant |
| `src/llms.rs:414:28: replace + with * in link_at` | CaughtMutant |
| `src/llms.rs:419:22: replace + with - in link_at` | CaughtMutant |
| `src/llms.rs:419:22: replace + with * in link_at` | CaughtMutant |
| `src/llms.rs:419:47: replace + with - in link_at` | MissedMutant |
| `src/llms.rs:419:47: replace + with * in link_at` | MissedMutant |
| `src/llms.rs:426:5: replace target_failure -> Option<String> with None` | CaughtMutant |
| `src/llms.rs:426:5: replace target_failure -> Option<String> with Some(String::new())` | CaughtMutant |
| `src/llms.rs:426:5: replace target_failure -> Option<String> with Some("xyzzy".into())` | CaughtMutant |
| `src/llms.rs:432:13: replace \|\| with && in target_failure` | CaughtMutant |
| `src/llms.rs:431:12: delete ! in target_failure` | CaughtMutant |
| `src/llms.rs:434:62: replace \|\| with && in target_failure` | CaughtMutant |
| `src/llms.rs:434:44: replace \|\| with && in target_failure` | CaughtMutant |
| `src/llms.rs:442:17: replace && with \|\| in target_failure` | MissedMutant |
| `src/llms.rs:444:56: replace \|\| with && in target_failure` | CaughtMutant |
| `src/llms.rs:446:19: replace \|\| with && in target_failure` | CaughtMutant |
| `src/llms.rs:460:5: replace valid_host -> bool with true` | CaughtMutant |
| `src/llms.rs:460:5: replace valid_host -> bool with false` | CaughtMutant |
| `src/llms.rs:465:13: replace && with \|\| in valid_host` | CaughtMutant |
| `src/llms.rs:464:13: replace && with \|\| in valid_host` | CaughtMutant |
| `src/llms.rs:463:13: replace && with \|\| in valid_host` | CaughtMutant |
| `src/llms.rs:462:9: delete ! in valid_host` | CaughtMutant |
| `src/llms.rs:463:16: delete ! in valid_host` | CaughtMutant |
| `src/llms.rs:464:16: delete ! in valid_host` | CaughtMutant |
| `src/llms.rs:465:64: replace \|\| with && in valid_host` | CaughtMutant |
| `src/llms.rs:465:69: replace == with != in valid_host` | CaughtMutant |
| `src/llms.rs:470:9: replace && with \|\| in valid_host` | CaughtMutant |
| `src/llms.rs:469:9: replace && with \|\| in valid_host` | CaughtMutant |
| `src/llms.rs:468:9: replace && with \|\| in valid_host` | CaughtMutant |
| `src/llms.rs:476:5: replace repo_path -> Option<&'a str> with None` | CaughtMutant |
| `src/llms.rs:476:5: replace repo_path -> Option<&'a str> with Some("")` | CaughtMutant |
| `src/llms.rs:476:5: replace repo_path -> Option<&'a str> with Some("xyzzy")` | CaughtMutant |

Rust mutation score v1 uses 100 × caught / (caught + missed + timed out), rounded down to one decimal place. No viable mutants gives N/A. Only the named production file is in scope. No extra exclusions.

## Reproduce the measurement

Use a disposable checkout of the measured commit on Linux x86-64 with Rust 1.100.1 and cargo-mutants 27.1.0. The run used default features and offline dependencies. The command temporarily changes the selected source file. The local run used a 30-second limit per mutation. The manual workflow allows 90 seconds. Both count a timeout as viable and uncaught.

~~~sh
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_TERM_COLOR=never RUST_TEST_THREADS=1 CARGO_PROFILE_TEST_OPT_LEVEL=0
cargo test --locked -p release-policy --lib llms::
cargo mutants --no-config --no-shuffle --package release-policy --file src/llms.rs --cargo-arg=--locked --cargo-arg=--lib --cargo-test-arg=llms:: --in-place --timeout 30
~~~

## Updates

This is the last verified result for the scope above. To refresh it, run the manual mutation workflow on the default branch, check the evidence and submit the report and badge together for review. A failed run leaves the last verified result in place.
