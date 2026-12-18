# Contributing

Thanks for helping. Bug reports with a way to reproduce them are the most valuable contribution.

## Building and testing

See [Building from source](README.md#building-from-source). Before opening a pull request:

```
cargo test --workspace
python tools/ci/signature_data.py
```

## Signatures

Everything under `signatures/` is maintained by an automated pipeline and is **append-only**: entries are never edited or removed. If you've confirmed a signature for a build that isn't covered, add it as a new entry by pull request. CI validates the format and refuses changes to existing entries.

## What won't be accepted

ReflectHook is an inspection and debugging tool. Pull requests that add covert-use features (stealth or antivirus evasion, remote deployment, persistence, data exfiltration) will be declined.

## License

By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), the same as the project.
