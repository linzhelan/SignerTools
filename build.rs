fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=assets/signertools.rc");
        println!("cargo:rerun-if-changed=assets/signertools.ico");
        embed_resource::compile("assets/signertools.rc", embed_resource::NONE)
            .manifest_required()
            .expect("compile the SignerTools icon");
    }
}
