DEPENDS:append = " clang-native libbpf-native lockdown-btf-header"

BPF_TARGET_ARCH ?= "${@{'aarch64': 'arm64', 'x86_64': 'x86'}.get(d.getVar('TARGET_ARCH'), '')}"
E2BPF_REQUIRED_KERNEL_CONFIG ?= "CONFIG_BPF CONFIG_BPF_SYSCALL CONFIG_DEBUG_INFO_BTF"
do_compile[depends] += "virtual/kernel:do_shared_workdir"

# Native clang does not accept Scarthgap's -fcanon-prefix-map.
BPF_CLANG_PREFIX_MAP = " \
    -ffile-prefix-map=${WORKDIR}=${TARGET_DBGSRC_DIR} \
    -ffile-prefix-map=${STAGING_DIR_NATIVE}= \
"

e2bpf_compile() {
    case "${TARGET_ARCH}:${BPF_TARGET_ARCH}" in
        aarch64:arm64|x86_64:x86) ;;
        *) bbfatal "Unsupported eBPF target: TARGET_ARCH=${TARGET_ARCH}, BPF_TARGET_ARCH=${BPF_TARGET_ARCH}; supported targets are aarch64 and x86_64" ;;
    esac

    kernel_config="${STAGING_KERNEL_BUILDDIR}/.config"
    test -s "$kernel_config" || \
        bbfatal "Kernel configuration is missing: $kernel_config"
    for option in ${E2BPF_REQUIRED_KERNEL_CONFIG}; do
        grep -qxF "$option=y" "$kernel_config" || \
            bbfatal "Kernel configuration requires $option=y for ${PN}"
    done

    ${STAGING_BINDIR_NATIVE}/clang -O2 -g -Wall \
        ${BPF_CLANG_PREFIX_MAP} \
        -target bpf -D__TARGET_ARCH_${BPF_TARGET_ARCH} \
        -I${RECIPE_SYSROOT}${includedir}/lockdown \
        -I${STAGING_INCDIR_NATIVE} \
        -I${STAGING_INCDIR_NATIVE}/bpf \
        -c "$1" -o "$2"
}
