// Build script: compile the eBPF C program and generate the Rust skeleton.
use libbpf_cargo::SkeletonBuilder;
use std::path::PathBuf;

fn main() {
    let bpf_src = PathBuf::from("bpf/filetop.bpf.c");
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR not set");
    let obj_out = PathBuf::from(&out_dir).join("filetop.bpf.o");
    let skel_out = PathBuf::from(&out_dir).join("filetop.skel.rs");

    let target_arch =
        std::env::var("CARGO_CFG_TARGET_ARCH").expect("CARGO_CFG_TARGET_ARCH not set");
    let (bpf_arch, multiarch_include) = match target_arch.as_str() {
        "x86_64" => ("x86", "x86_64-linux-gnu"),
        "aarch64" => ("arm64", "aarch64-linux-gnu"),
        other => panic!("unsupported target architecture for BPF build: {other}"),
    };

    let clang_args: Vec<String> = vec![
        "-g".into(),
        "-O2".into(),
        "-target".into(),
        "bpf".into(),
        format!("-D__TARGET_ARCH_{bpf_arch}"),
        format!("-I/usr/include/{multiarch_include}"),
        "-Ibpf".into(),
    ];

    SkeletonBuilder::new()
        .source(bpf_src.clone())
        .obj(&obj_out)
        .clang_args(&clang_args)
        .build_and_generate(&skel_out)
        .expect("skeleton generation failed");

    println!("cargo:rerun-if-changed={}", bpf_src.display());
    println!("cargo:rerun-if-changed=bpf/vmlinux.h");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");
}
