#!/usr/bin/env bash
# Downloaded sources shared by setup and the independent rebuild check.
LINUX_VERSION=6.18.65
LINUX_SHA256=c92606f956f09dc50b5a0e2af9e86763fce27ada1647de97f8d1ac8cfc95801d
RUSTUP_VERSION=1.29.1
# Cargo's trim-paths fix for dependencies outside the workspace (2026-10-24).
# Use this build tool with the existing, separately pinned Rust compilers.
L4H_CARGO_DATE=2026-11-14
# Prebuilt rustup-init and Cargo run on the build host: pin them per host
# triple. Other hosts get no pins (only the Linux pins above apply there),
# and the scripts that download these tools refuse to run.
L4H_HOST_TRIPLE=${L4H_HOST_TRIPLE:-$(uname -m)-unknown-linux-gnu}
case $L4H_HOST_TRIPLE in
    x86_64-unknown-linux-gnu)
        RUSTUP_SHA256=dda7234360b7f578ca8b0ddcb80145646fa61a67c1720a5abc7051b35c9fcb71
        L4H_CARGO_SHA256=53dc95e6912a58ae1106a6c59b6e2c48d790cbee81dd379246097ee547966609
        ;;
    aarch64-unknown-linux-gnu)
        RUSTUP_SHA256=15f6e4ce9f583b929c996c91562bad6d4454f3281de858b02cdfdef615fac433
        L4H_CARGO_SHA256=47ccde54a8ad148dc81e7bb21afff6a2f33fd3a470fb1619f242352311b987f2
        ;;
    *)
        RUSTUP_SHA256=
        L4H_CARGO_SHA256=
        ;;
esac
