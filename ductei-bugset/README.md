# ductei-bugset

20 real bugs from the public history of DUCTEI (12), LIMEN (6) and Qallow (2), frozen, plus a
runner that asks a model to fix each one and logs the score. 15 are for tuning (`dev`), 5 are
held out (`heldout`). `bugset list` shows them.

Each task checks out the commit where the bug was fixed, puts the old bug back in one file, and
shows the model that file, the failing test's output, and the test itself when it lives in another
file. A task passes only when the named tests pass and the whole test command exits 0. Inline Rust
tests are restored before the run, so a reply cannot edit them.

```powershell
cargo build --release -p ductei-bugset
.\target\release\bugset.exe check --work D:\bugset
.\target\release\bugset.exe run --work D:\bugset --model fake-fix --fake fix
.\target\release\bugset.exe run --work D:\bugset --model fake-unchanged --fake unchanged
```

Run `check` first on every machine. It proves that every bug fails its test and that the old fix
passes. Then `fake-fix` must score 100% and `fake-unchanged` 0%.

## A real model

`-- PROGRAM ARGS` names a command that gets the request on stdin and prints one JSON object:
`{"reply": "...", "prompt_tokens": 123, "completion_tokens": 45}`. Leave the token fields out if
they are unknown. The command runs in the folder you started bugset from and keeps your full
environment; the tests do not. There is no Ollama or LM Studio adapter in here yet.

Edit formats: `--format whole` (the complete file) or `--format blocks` (SEARCH/REPLACE edits).
Three files are close to 100 KB, too long for many local models to send back whole.

## The log

One JSON line per attempt in `<work>/runs.jsonl`: `run_id` (unique per attempt), `unix_ms`,
`set_version`, `set_sha256`, `task`, `split`, `model`, `edit_format`, `outcome`, `reason`,
`seconds`, `model_seconds`, `test_seconds`, `prompt_tokens`, `completion_tokens`.

`outcome` is `pass`, `fail`, or `error`. `error` means the attempt could not be judged (no
network, missing tool, broken model command), so leave it out of a pass rate. A model that runs
past `--timeout` is a `fail`.

## Limits

- **`run` executes code a model wrote, on this machine.** The tests get a cleaned environment and
  a time limit, nothing more: that code can still read your files and use the network. Use a
  container or a spare machine for a model you do not trust.
- Ctrl-C stops bugset but not a test that is running at that moment. End it by hand if it loops.
- Needs git, Rust 1.89 or newer, and Python with pytest for LIMEN (`--python`, tested with 3.13).
  `qallow-credential-key` also needs make and a C compiler.
- Needs network, not only the first time: several DUCTEI tasks look up dependencies on every run,
  and the versions of a few unused ones can drift.
- One `run` or `check` at a time per work folder. A second one is refused.
- Three tasks (`router-dotdot-path`, `verify-path-separator`, `qallow-credential-key`) are skipped on
  Windows, which leaves 17.
- All of this is public, so a model may have seen the fixes in training. Held out means only that
  you do not tune prompts against those 5.
- Two LIMEN fixes landed without a test, so theirs were written for this set (`test = "added"`).
- Old DUCTEI commits name the private QFLTL repo for an optional dependency these tests never
  build. The scratch copy points at the public qfltl-crypto instead.
- Some original fixes also added fields or functions that the test needs. There the old bug was
  re-created on the fixed code, so the start file is not byte for byte the historic one.
- Code in the target file can still cheat, for example by redefining `assert_eq!` or by printing
  the success line and exiting 0. Read the code before trusting a surprising pass.

The set is hashed. To change it, bump `version` in `tasks.toml` and the hash in `src/lib.rs`;
results from different hashes are not comparable.
