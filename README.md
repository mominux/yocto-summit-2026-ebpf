This layer was prepared for my presentation at Yocto Project Summit 2026.
I extracted it from the `meta-lockdown` layer I presented at Open Source Summit
Europe 2026 and adapted it for this talk. I was too lazy to rename it, so it
kept the same name. ;) It has since been renamed to `meta-e2bpf`.

## Clone Project:
git clone https://github.com/mominux/yocto-summit-2026-ebpf.git
cd yocto-summit-2026-ebpf

## Install requirements:
python3 -m venv ~/.venvs/yocto-kas                    
source ~/.venvs/yocto-kas/bin/activate
pip install -r requirements.txt
kas --version

## Optional: reuse existing downloads and sstate cache

To reuse your existing BitBake downloads and sstate cache, copy the example
overlay:

```sh
cp kas/local-cache.yml.example kas/local-cache.yml
```

Edit `kas/local-cache.yml` and set `DL_DIR` and `SSTATE_DIR` to the absolute
paths of your existing directories. Make sure they are writable. The file is
Git-ignored, and `env.sh` automatically includes it in `KAS_FILE` when sourced.
If you create or change the overlay after sourcing `env.sh`, source it again.

## Build resources

My build machine had limited resources, so `kas/e2bpf.yml` limits
`BB_NUMBER_THREADS`, `PARALLEL_MAKE`, and `PARALLEL_MAKEINST` to 2. This
reduces parallelism and memory pressure; it is not a hard RAM limit. If your
machine has plenty of resources, adjust these settings or comment out the
three assignments in the `build-resources` section to use the default
parallelism.

## Create build environment:
source ./env.sh
kas --version
echo "$KAS_WORK_DIR"
echo "$KAS_FILE"

## Build image:
kas build "$KAS_FILE"

## Run OEQA test:
kas shell "$KAS_FILE" -c 'bitbake -c testimage lockdown-image'

## Run Qemu :
kas shell "$KAS_FILE" -c 'runqemu qemuarm64 ext4 slirp nographic'

## Using the layer in another Yocto project

The tested configuration is Scarthgap, `qemuarm64`, `linux-yocto`, and
systemd. The layer requires OpenEmbedded-Core,
`meta-openembedded/meta-oe` for libbpf and bpftool, and `meta-clang` for
Clang, even when `e2bpf` is disabled. Use compatible Scarthgap revisions.
Other machines and kernel providers have not been validated.

Add these layers and `meta-e2bpf` to your build's `BBLAYERS`. For the tested
configuration, enable systemd and the layer's eBPF integration in your distro
or build configuration:

```bitbake
INIT_MANAGER = "systemd"
DISTRO_FEATURES:append = " systemd seccomp pam e2bpf"
```

Choose the security packages in your image recipe or build configuration:

```bitbake
IMAGE_INSTALL:append = " netguard"
```

Use `fileguard` instead for the Fileguard demo, or
`packagegroup-e2bpf-security` to install both. Fileguard currently depends on
`lockdown-demo` and protects `/etc/lockdown-demo/device.conf`. The loader
services are not enabled automatically.

Recipes can inherit `e2bpf` and call `e2bpf_compile` with a source and output
path to compile BPF objects using the shared kernel-derived header. The class
accepts AArch64 and x86-64 targets; only AArch64 has been tested.

Without `e2bpf` in `DISTRO_FEATURES`, the layer does not apply its eBPF kernel
fragment or enable its systemd eBPF integration. This does not disable eBPF
features supplied by other layers or kernel configuration. The security
recipes require the eBPF integration and the corresponding kernel capabilities.

## Building a BPF object in a recipe

The [Netguard recipe](meta-e2bpf/recipes-bpf/netguard/netguard_1.0.bb) is a
working example. It adds `netguard.bpf.c` to `SRC_URI`, inherits `e2bpf`, and
compiles and installs the object. These excerpts show the relevant parts:

```bitbake
inherit systemd e2bpf

do_compile() {
    e2bpf_compile "${WORKDIR}/netguard.bpf.c" "${B}/netguard.bpf.o"
    # Netguard also compiles its userspace probe here.
}

do_install() {
    install -d ${D}${libdir}/bpf
    install -m 0644 ${B}/netguard.bpf.o ${D}${libdir}/bpf/netguard.bpf.o
    # Netguard also installs its probe and systemd service here.
}

FILES:${PN} = " \
    ${libdir}/bpf/netguard.bpf.o \
    ${bindir}/ld-connect \
    ${systemd_system_unitdir}/netguard-load.service \
"
```

In your own recipe, add your source file to `SRC_URI`, call `e2bpf_compile`
with its input and output paths, and include the installed object in your
package's `FILES:${PN}`. The class adds the native Clang, libbpf and
kernel-derived header build dependencies. It compiles the object but does not
provide a loader or attach the program; your recipe must provide those as
needed. See Netguard for its loader service and runtime dependencies.

The tested `linux-yocto` configuration enables `e2bpf` as shown above and
provides BPF, BTF, and the hooks required by the applications. Netguard needs
cgroup BPF; Fileguard needs BPF LSM enabled and active at runtime. Other
kernel providers must supply equivalent configuration and export the kernel's
`.BTF` section as `${STAGING_KERNEL_BUILDDIR}/vmlinux.btf` during
`do_shared_workdir`; the class checks the kernel configuration for BPF, BPF syscall, and BTF
support. Recipes can append additional required built-in options to
`E2BPF_REQUIRED_KERNEL_CONFIG`, as Netguard and Fileguard do for their hooks.
These checks do not prove that the hooks are active at runtime.

To build the example using this repository's kas configuration:

```sh
source ./env.sh
kas shell "$KAS_FILE" -c 'bitbake netguard'
```