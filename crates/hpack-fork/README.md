# hpack (vendored fork)

Vendored copy of [mlalic/hpack-rs](https://github.com/mlalic/hpack-rs) 0.3.0
(MIT licensed, see `LICENSE`), with one deliberate change: `Decoder` (and its
internal `HeaderTable`/`DynamicTable` state) now derives `Clone`.

## Why

ReflectHook's Intercept tab needs to show a human a decoded preview of a held
HTTP/2 HEADERS frame *before* they've decided whether to forward, edit, or
drop it — but HPACK's dynamic table is stateful across the whole connection,
and the real decode state (used to correctly render every other frame on
this connection, forwarded or not) must never be mutated by a speculative
preview of content that might still get edited or dropped. Upstream's
`Decoder` has no way to snapshot its state for exactly this kind of
throwaway lookahead. Cloning the whole decoder (static table pointer, plus
the dynamic table's small `VecDeque`) is cheap and makes this safe: decode
a clone for the preview, keep the real decoder untouched until the actual
resolved bytes (original or edited) get fed through it for real, exactly
once, same as today.

No other behavior is changed from upstream — same encoding/decoding rules,
same public API. The unused `interop_tests` Cargo feature (and its
`rustc_serialize` dependency) was dropped since nothing here uses it.
