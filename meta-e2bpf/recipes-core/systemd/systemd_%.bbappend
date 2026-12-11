FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
SRC_URI:append = "${@bb.utils.contains('DISTRO_FEATURES', 'e2bpf', ' file://0003-core-fix-bpf-link-replacement-leak-255.22.patch', '', d) if d.getVar('PV') == '255.22' else ''}"
SRC_URI:append = "${@bb.utils.contains('DISTRO_FEATURES', 'e2bpf', ' file://0002-meson-bpf-drop-host-leaking-isystem-idirafter.patch', '', d)}"
PACKAGECONFIG[bpf-framework] = "-Dbpf-framework=true,,clang-native bpftool-native libbpf,libbpf"
PACKAGECONFIG:append = "${@bb.utils.contains('DISTRO_FEATURES', 'e2bpf', ' bpf-framework cgroupv2', '', d)}"

python () {
    if bb.utils.contains('DISTRO_FEATURES', 'e2bpf', True, False, d):
        d.setVar('CCC_OVERRIDE_OPTIONS', '^--sysroot=${STAGING_DIR_TARGET}')
        d.setVarFlag('CCC_OVERRIDE_OPTIONS', 'export', '1')
}
