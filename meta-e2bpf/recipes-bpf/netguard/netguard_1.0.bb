SUMMARY = "netguard — custom cgroup/connect4 eBPF egress-port guard"
DESCRIPTION = "Compiles a small CO-RE eBPF program that blocks outbound IPv4 \
connections to a configurable destination port, plus a systemd loader that pins it for \
attachment via BPFProgram=connect4:."
LICENSE = "MIT & GPL-2.0-only"
LIC_FILES_CHKSUM = " \
    file://${COMMON_LICENSE_DIR}/MIT;md5=0835ade698e0bcf8506ecda2f7b4f302 \
    file://${COMMON_LICENSE_DIR}/GPL-2.0-only;md5=801f80980d171dd6425610833a22dbe6 \
"

SRC_URI = " \
    file://netguard.bpf.c \
    file://netguard-load.service \
    file://ld-connect.c \
"
S = "${WORKDIR}"

inherit systemd e2bpf

E2BPF_REQUIRED_KERNEL_CONFIG:append = " CONFIG_CGROUP_BPF"

do_compile() {
    e2bpf_compile "${WORKDIR}/netguard.bpf.c" "${B}/netguard.bpf.o"

    # Small target-native connect() probe used by the demo and oeqa tests.
    ${CC} ${CFLAGS} -O2 -Wall \
        ${WORKDIR}/ld-connect.c -o ${B}/ld-connect ${LDFLAGS}
}

do_install() {
    install -d ${D}${libdir}/bpf
    install -m 0644 ${B}/netguard.bpf.o ${D}${libdir}/bpf/netguard.bpf.o

    install -d ${D}${bindir}
    install -m 0755 ${B}/ld-connect ${D}${bindir}/ld-connect

    install -d ${D}${systemd_system_unitdir}
    sed -e "s|@LIBDIR@|${libdir}|g" \
        -e "s|@SBINDIR@|${sbindir}|g" \
        ${WORKDIR}/netguard-load.service > ${D}${systemd_system_unitdir}/netguard-load.service
}

SYSTEMD_SERVICE:${PN} = "netguard-load.service"
SYSTEMD_AUTO_ENABLE:${PN} = "disable"
RDEPENDS:${PN} = "bpftool"
FILES:${PN} = " \
    ${libdir}/bpf/netguard.bpf.o \
    ${bindir}/ld-connect \
    ${systemd_system_unitdir}/netguard-load.service \
"
