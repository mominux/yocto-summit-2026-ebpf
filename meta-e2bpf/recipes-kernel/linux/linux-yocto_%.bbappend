FILESEXTRAPATHS:prepend := "${THISDIR}/files:"

SRC_URI:append = "${@bb.utils.contains('DISTRO_FEATURES', 'e2bpf', ' file://lockdown-bpf.cfg', '', d)}"
DEPENDS:append = "${@bb.utils.contains('DISTRO_FEATURES', 'e2bpf', ' pahole-native', '', d)}"
EXTRA_OEMAKE:append = "${@bb.utils.contains('DISTRO_FEATURES', 'e2bpf', ' PAHOLE=${STAGING_BINDIR_NATIVE}/pahole', '', d)}"

do_shared_workdir:append() {
    if [ "${@bb.utils.contains('DISTRO_FEATURES', 'e2bpf', '1', '0', d)}" = "1" ]; then
        test -s "${B}/vmlinux" || bbfatal "Kernel vmlinux is missing"

        ${KERNEL_OBJCOPY} \
            --dump-section .BTF=${STAGING_KERNEL_BUILDDIR}/vmlinux.btf \
            --only-section=.BTF "${B}/vmlinux" "${T}/vmlinux-btf-extract"
        rm -f "${T}/vmlinux-btf-extract"

        test -s "${STAGING_KERNEL_BUILDDIR}/vmlinux.btf" || \
            bbfatal "Kernel .BTF section export failed"
    fi
}