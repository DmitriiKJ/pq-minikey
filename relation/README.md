# Reference relation

The minikey relation in plain Rust. The zkVM guests run this crate as is, and the
hand-written STARK is tested against it.

```sh
cargo test -p minikey-relation --release
cargo run -p minikey-relation --example statement    # prints: minikey h160 sk
```

The `statement` example prints the test statement every benchmark uses.
