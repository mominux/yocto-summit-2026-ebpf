# SPDX-License-Identifier: MIT
import json
import shlex
import time
import uuid

from oeqa.runtime.case import OERuntimeTestCase


class E2bpfLifecycle(OERuntimeTestCase):
    def _run(self, command):
        status, output = self.target.run(command, timeout=30)
        self.assertEqual(status, 0, f"{command}: {output}")
        return output

    def _json(self, command):
        rows = json.loads(self._run(command))
        self.assertIsInstance(rows, list, command)
        return rows

    def _wait(self, check, message):
        deadline = time.monotonic() + 10
        while True:
            result = check()
            if result:
                return result
            if time.monotonic() >= deadline:
                self.fail(message)
            time.sleep(0.25)

    def _property(self, unit, prop):
        return self._run(
            f"systemctl show {unit} -p {prop} --value"
        ).strip()

    def _cleanup_unit(self, unit):
        self.target.run(f"systemctl stop {unit}", timeout=30)
        self.target.run(f"systemctl reset-failed {unit}", timeout=30)
        self._wait(
            lambda: self._property(unit, "ActiveState") == "inactive",
            f"{unit} did not become inactive")

    def _start_fs_unit(self):
        unit = f"e2bpf-fs-{uuid.uuid4().hex[:12]}.service"
        self.assertEqual(self._property(unit, "LoadState"), "not-found")
        self.addCleanup(self._cleanup_unit, unit)
        probe = ('cat /proc/version >/dev/null; echo "proc exit=$?"; '
                 'cat /etc/os-release >/dev/null; echo "etc exit=$?"; '
                 'exec sleep 120')
        self._run(
            f"systemd-run --unit={unit} -p Type=exec -p Restart=no "
            "-p CollectMode=inactive-or-failed -p RuntimeMaxSec=120 "
            "-p RestrictFileSystems=~proc -- /bin/sh -c "
            + shlex.quote(probe))
        return unit

    def _fs_entries(self, outer):
        entries = self._json(f"bpftool -j map dump id {outer}")
        return {
            int.from_bytes(bytes(int(b, 16) for b in e["key"]), "little"):
                e["inner_map_id"]
            for e in entries
        }

    def _fs_generation(self, unit, outer):
        self.assertEqual(self._property(unit, "ActiveState"), "active")
        cg = self._property(unit, "ControlGroup")
        self.assertTrue(cg.startswith("/"), cg)
        cgid = int(self._run(
            "stat -c '%i' " + shlex.quote("/sys/fs/cgroup" + cg)))
        inner = self._wait(lambda: self._fs_entries(outer).get(cgid),
                           f"No filesystem policy for {unit}, cgroup {cgid}")
        invocation = self._property(unit, "InvocationID")
        self.assertRegex(invocation, r"^[0-9a-f]{32}$")
        def journal():
            out = self._run("journalctl -b --no-pager -o cat "
                            f"_SYSTEMD_INVOCATION_ID={invocation}")
            return out if "etc exit=" in out else None
        out = self._wait(journal, f"No probe result for {unit}")
        self.assertIn("proc exit=1", out)
        self.assertIn("Operation not permitted", out)
        self.assertIn("etc exit=0", out)
        return cgid, inner

    def _assert_fs_released(self, outer, generation, current=None):
        cgid, inner = generation
        def released():
            entries = self._fs_entries(outer)
            maps = {m["id"] for m in self._json("bpftool -j map show")}
            key_released = (current is not None and cgid == current[0]) or cgid not in entries
            map_released = (current is not None and inner == current[1]) or inner not in maps
            return key_released and map_released
        self._wait(released, f"Retained cgroup {cgid} or inner map {inner}")

    def test_filesystem_lifecycle(self):
        self._run("cat /proc/version && cat /etc/os-release")
        programs = self._json("bpftool -j prog show")
        lsm = [p for p in programs if p["type"] == "lsm"
               and p.get("name", "").startswith("restrict_filesys")]
        self.assertEqual(len(lsm), 1, lsm)
        prog_id = lsm[0]["id"]
        maps = self._json("bpftool -j map show")
        outer = [m["id"] for m in maps if m["id"] in lsm[0]["map_ids"]
                 and m["type"] == "hash_of_maps"]
        self.assertEqual(len(outer), 1, outer)
        outer = outer[0]
        links = [l["id"] for l in self._json("bpftool -j link show")
                 if l["prog_id"] == prog_id]
        self.assertEqual(len(links), 1, links)

        unit = self._start_fs_unit()
        first = self._fs_generation(unit, outer)
        self._run(f"systemctl restart {unit}")
        second = self._fs_generation(unit, outer)
        self._assert_fs_released(outer, first, current=second)
        self._run(f"systemctl stop {unit}")
        self._assert_fs_released(outer, second)

        unit = self._start_fs_unit()
        third = self._fs_generation(unit, outer)
        self._run(f"systemctl kill --kill-whom=main --signal=SIGKILL {unit}")
        self._assert_fs_released(outer, third)
        self._wait(
            lambda: "Failed with result 'signal'" in self._run(
                f"journalctl -b -u {unit} --no-pager -o cat"),
            f"No signal failure recorded for {unit}")
        self._wait(lambda: self._property(unit, "ActiveState") == "inactive",
                   f"{unit} was not collected after SIGKILL")
        self._run(f"bpftool -j prog show id {prog_id}")
        self._run(f"bpftool -j map show id {outer}")
        # bpftool 7.3 can return 255 for a successful single-link query.
        # Enumerate links and assert the exact identity and program association.
        self.assertIn(
            (links[0], prog_id),
            {(l["id"], l["prog_id"])
             for l in self._json("bpftool -j link show")})

    def _start_ip_unit(self):
        unit = f"e2bpf-ip-{uuid.uuid4().hex[:12]}.service"
        self.assertEqual(self._property(unit, "LoadState"), "not-found")
        self.addCleanup(self._cleanup_unit, unit)
        probe = (
            'n=0; while :; do '
            'ping -c 1 -W 2 127.0.0.1 >/dev/null 2>&1; a=$?; '
            'ping -c 1 -W 2 127.0.0.2 >/dev/null 2>&1; d=$?; '
            'n=$((n+1)); echo "probe=$n allow=$a deny=$d"; '
            'sleep 1; done'
        )
        self._run(
            f"systemd-run --unit={unit} -p Type=exec -p Restart=no "
            "-p CollectMode=inactive-or-failed -p RuntimeMaxSec=180 "
            "-p IPAddressDeny=any -p IPAddressAllow=127.0.0.1/32 "
            "-- /bin/sh -c " + shlex.quote(probe))
        return unit

    def _ip_probe(self, unit, after=0):
        invocation = self._property(unit, "InvocationID")
        self.assertRegex(invocation, r"^[0-9a-f]{32}$")

        def check():
            out = self._run(
                "journalctl -b --no-pager -o cat "
                f"_SYSTEMD_INVOCATION_ID={invocation}")
            latest = 0
            for line in out.splitlines():
                if line.startswith("probe="):
                    seq, allow, deny = line.split()
                    self.assertEqual(allow, "allow=0", line)
                    self.assertEqual(deny, "deny=1", line)
                    latest = max(latest, int(seq.split("=")[1]))
            return latest if latest > after else None

        return self._wait(check, f"No fresh IP probe for {unit}")

    def _ip_generation(self, unit):
        self.assertEqual(self._property(unit, "ActiveState"), "active")
        pid = int(self._property(unit, "MainPID"))
        self.assertGreater(pid, 0)
        cg = self._property(unit, "ControlGroup")
        self.assertTrue(cg.startswith("/"), cg)
        path = shlex.quote("/sys/fs/cgroup" + cg)
        cgid = int(self._run("stat -c '%i' " + path))

        rows = self._json("bpftool -j cgroup show " + path)
        hooks = {"cgroup_inet_ingress", "cgroup_inet_egress"}
        attached = [r for r in rows if r["attach_type"] in hooks]
        self.assertEqual(len(attached), 2, rows)
        self.assertEqual({r["attach_type"] for r in attached}, hooks)
        programs = {r["id"] for r in attached}
        self.assertEqual(len(programs), 2)

        inventory = {p["id"]: p for p in self._json("bpftool -j prog show")}
        maps = set()
        for prog in programs:
            self.assertIn(prog, inventory)
            self.assertEqual(inventory[prog]["type"], "cgroup_skb")
            maps.update(inventory[prog].get("map_ids", []))
        self.assertTrue(maps, "No IP policy maps")
        self.assertTrue(maps <= {
            m["id"] for m in self._json("bpftool -j map show")})

        links = set()
        for link in self._json("bpftool -j link show"):
            if link["prog_id"] in programs:
                self.assertEqual(link["cgroup_id"], cgid, link)
                links.add(link["id"])
        return {
            "pid": pid, "cgid": cgid,
            "invocation": self._property(unit, "InvocationID"),
            "attachments": {(r["attach_type"], r["id"]) for r in attached},
            "programs": programs, "maps": maps, "links": links,
        }

    def _assert_ip_released(self, generation):
        def released():
            for kind, key in (("prog", "programs"), ("map", "maps"),
                              ("link", "links")):
                live = {r["id"] for r in self._json(f"bpftool -j {kind} show")}
                if generation[key] & live:
                    return False
            return True

        self._wait(released, f"IP resources retained: {generation}")

    def test_ip_lifecycle_isolation(self):
        self._run("ping -c 1 -W 2 127.0.0.1 && ping -c 1 -W 2 127.0.0.2")

        a = self._start_ip_unit()
        b = self._start_ip_unit()
        self._ip_probe(a)
        self._ip_probe(b)
        first_a = self._ip_generation(a)
        first_b = self._ip_generation(b)
        self.assertNotEqual(first_a["cgid"], first_b["cgid"])
        for key in ("programs", "maps", "links"):
            self.assertFalse(first_a[key] & first_b[key], key)

        self._run(f"systemctl stop {a}")
        self._assert_ip_released(first_a)

        # Wait for two further probes: the first may already be in progress.
        last = self._ip_probe(b)
        self._ip_probe(b, after=last + 1)
        self.assertEqual(first_b, self._ip_generation(b))

        self._run(f"systemctl restart {b}")
        self._ip_probe(b)
        second_b = self._ip_generation(b)
        self.assertNotEqual(first_b["invocation"], second_b["invocation"])
        self._assert_ip_released(first_b)

        self._run(f"systemctl stop {b}")
        self._assert_ip_released(second_b)

    def _pid1_link_ids(self):
        def read():
            status, out = self.target.run(
                "grep -h '^link_id:' /proc/1/fdinfo/* 2>/dev/null",
                timeout=30)
            if status != 0:
                return None
            return {int(line.split()[1]) for line in out.splitlines()
                    if line.startswith("link_id:")}

        return self._wait(read, "Cannot read PID 1 BPF link references")

    def _linked_generation(self, unit, hooks, prog_type):
        self.assertEqual(self._property(unit, "ActiveState"), "active")
        pid = int(self._property(unit, "MainPID"))
        self.assertGreater(pid, 0)
        cg = self._property(unit, "ControlGroup")
        self.assertTrue(cg.startswith("/"), cg)
        path = shlex.quote("/sys/fs/cgroup" + cg)
        cgid = int(self._run("stat -c '%i' " + path))

        rows = self._json("bpftool -j cgroup show " + path)
        attached = {(r["attach_type"], r["id"]) for r in rows
                    if r["attach_type"] in hooks}
        self.assertEqual(len(attached), len(hooks), rows)
        self.assertEqual({hook for hook, _ in attached}, hooks)
        programs = {prog for _, prog in attached}
        self.assertEqual(len(programs), len(hooks))

        inventory = {p["id"]: p for p in self._json("bpftool -j prog show")}
        maps = set()
        for prog in programs:
            self.assertIn(prog, inventory)
            self.assertEqual(inventory[prog]["type"], prog_type)
            maps.update(inventory[prog].get("map_ids", []))
        self.assertTrue(maps, "No policy maps")
        self.assertTrue(maps <= {
            m["id"] for m in self._json("bpftool -j map show")})

        links = set()
        linked = set()
        for link in self._json("bpftool -j link show"):
            if link["prog_id"] in programs:
                self.assertEqual(link["type"], "cgroup", link)
                self.assertEqual(link["cgroup_id"], cgid, link)
                links.add(link["id"])
                linked.add((link["attach_type"], link["prog_id"]))

        self.assertEqual(linked, attached)
        self.assertEqual(len(links), len(hooks))
        self.assertTrue(links <= self._pid1_link_ids(),
                        "PID 1 does not own all expected links")

        return {
            "pid": pid, "cgid": cgid,
            "invocation": self._property(unit, "InvocationID"),
            "attachments": attached,
            "programs": programs, "maps": maps, "links": links,
        }

    def _assert_linked_released(self, generation):
        retained = {}

        def released():
            retained.clear()
            for kind, key in (("link", "links"), ("prog", "programs"),
                              ("map", "maps")):
                live = {r["id"] for r in self._json(f"bpftool -j {kind} show")}
                retained[key] = generation[key] & live
            retained["pid1_links"] = generation["links"] & self._pid1_link_ids()
            return not any(retained.values())

        # Include the observed IDs in the failure message.
        try:
            self._wait(released, "Obsolete BPF generation not released")
        except AssertionError as exc:
            self.fail(f"{exc}; retained={retained}; generation={generation}")

    def _bind_probe_command(self):
        return (
            'for port in 18080 18081; do '
            'LC_ALL=C systemd-socket-activate '
            '-l 127.0.0.1:$port /bin/true & pid=$!; '
            'sleep 2; '
            'if kill -0 "$pid" 2>/dev/null; then '
            'kill "$pid" || exit 1; wait "$pid" 2>/dev/null; '
            'echo "port=$port listening"; '
            'else wait "$pid"; rc=$?; echo "port=$port exit=$rc"; fi; '
            'done; echo "bind probe done"'
        )

    def _assert_bind_probe(self, out, restricted):
        self.assertIn("bind probe done", out)
        self.assertIn("Listening on 127.0.0.1:18080 as", out)
        self.assertIn("port=18080 listening", out)
        if restricted:
            self.assertIn(
                "Failed to listen on 127.0.0.1:18081: Operation not permitted",
                out)
            self.assertIn("port=18081 exit=1", out)
            self.assertNotIn("port=18081 listening", out)
        else:
            self.assertIn("Listening on 127.0.0.1:18081 as", out)
            self.assertIn("port=18081 listening", out)

    def _bind_generation(self, unit):
        invocation = self._property(unit, "InvocationID")
        self.assertRegex(invocation, r"^[0-9a-f]{32}$")

        def journal():
            out = self._run(
                "journalctl -b --no-pager -o cat "
                f"_SYSTEMD_INVOCATION_ID={invocation}")
            return out if "bind probe done" in out else None

        out = self._wait(journal, f"No bind probe result for {unit}")
        self._assert_bind_probe(out, restricted=True)
        return self._linked_generation(
            unit, {"cgroup_inet4_bind", "cgroup_inet6_bind"}, "cgroup_sock_addr")

    def test_socket_bind_restart(self):
        probe = self._bind_probe_command()
        self._assert_bind_probe(
            self._run("/bin/sh -c " + shlex.quote(probe)), restricted=False)

        unit = f"e2bpf-bind-{uuid.uuid4().hex[:12]}.service"
        self.assertEqual(self._property(unit, "LoadState"), "not-found")
        self.addCleanup(self._cleanup_unit, unit)
        self._run(
            f"systemd-run --unit={unit} -p Type=exec -p Restart=no "
            "-p CollectMode=inactive-or-failed -p StartLimitIntervalSec=0 "
            "-p RuntimeMaxSec=180 -p SocketBindDeny=any "
            "-p SocketBindAllow=ipv4:tcp:18080 -- /bin/sh -c "
            + shlex.quote(probe + "; exec sleep 180"))

        previous = self._bind_generation(unit)
        for cycle in range(1, 11):
            self._run(f"systemctl restart {unit}")
            current = self._bind_generation(unit)
            self.assertNotEqual(
                previous["invocation"], current["invocation"],
                f"Restart {cycle} did not create a new invocation")
            self._assert_linked_released(previous)
            previous = current

        self._run(f"systemctl stop {unit}")
        self._assert_linked_released(previous)

    def _start_iface_unit(self, restriction):
        unit = f"e2bpf-iface-{uuid.uuid4().hex[:12]}.service"
        self.assertEqual(self._property(unit, "LoadState"), "not-found")
        self.addCleanup(self._cleanup_unit, unit)
        probe = ('ping -c 1 -W 2 127.0.0.1; '
                 'echo "loopback exit=$?"; exec sleep 180')
        self._run(
            f"systemd-run --unit={unit} -p Type=exec -p Restart=no "
            "-p CollectMode=inactive-or-failed -p StartLimitIntervalSec=0 "
            "-p RuntimeMaxSec=180 -p "
            + shlex.quote(f"RestrictNetworkInterfaces={restriction}")
            + " -- /bin/sh -c " + shlex.quote(probe))
        return unit

    def _iface_generation(self, unit, expected_exit):
        invocation = self._property(unit, "InvocationID")
        self.assertRegex(invocation, r"^[0-9a-f]{32}$")

        def journal():
            out = self._run(
                "journalctl -b --no-pager -o cat "
                f"_SYSTEMD_INVOCATION_ID={invocation}")
            return out if "loopback exit=" in out else None

        out = self._wait(journal, f"No loopback probe result for {unit}")
        results = [line.strip() for line in out.splitlines()
                   if line.startswith("loopback exit=")]
        self.assertEqual(results, [f"loopback exit={expected_exit}"], out)

        generation = self._linked_generation(
            unit, {"cgroup_inet_ingress", "cgroup_inet_egress"}, "cgroup_skb")
        self.assertEqual(generation["invocation"], invocation)
        return generation

    def test_interface_restart(self):
        self._run("ping -c 1 -W 2 127.0.0.1")

        unit = self._start_iface_unit("lo")
        previous = self._iface_generation(unit, expected_exit=0)

        for cycle in range(1, 11):
            self._run(f"systemctl restart {unit}")
            current = self._iface_generation(unit, expected_exit=0)
            self.assertNotEqual(
                previous["invocation"], current["invocation"],
                f"Restart {cycle} did not create a new invocation")
            self._assert_linked_released(previous)
            previous = current

        self._run(f"systemctl stop {unit}")
        self._assert_linked_released(previous)

        self._run("ping -c 1 -W 2 127.0.0.1")
        denied = self._start_iface_unit("~lo")
        generation = self._iface_generation(denied, expected_exit=1)
        self._run(f"systemctl stop {denied}")
        self._assert_linked_released(generation)
        self._run("ping -c 1 -W 2 127.0.0.1")

    def _pid1_bpf_refs(self):
        def read():
            status, out = self.target.run(
                "grep -h -E '^(prog_id|map_id|link_id):' "
                "/proc/1/fdinfo/* 2>/dev/null", timeout=30)
            if status != 0:
                return None
            refs = {"prog_id": set(), "map_id": set(), "link_id": set()}
            for line in out.splitlines():
                field, value = line.split(":", 1)
                refs[field].add(int(value.strip()))
            return refs

        return self._wait(read, "Cannot read PID 1 BPF references")

    def _start_crash_unit(self, policy, mode):
        unit = f"e2bpf-crash-{policy}-{uuid.uuid4().hex[:12]}.service"
        properties = {
            "ip": "-p IPAddressDeny=any -p IPAddressAllow=127.0.0.1/32",
            "bind": "-p SocketBindDeny=any -p SocketBindAllow=ipv4:tcp:18080",
            "iface": "-p RestrictNetworkInterfaces=lo",
        }
        self.assertEqual(self._property(unit, "LoadState"), "not-found")
        self.addCleanup(self._cleanup_unit, unit)
        self._run(
            f"systemd-run --unit={unit} -p Type=exec -p Restart=no "
            f"-p CollectMode={mode} -p RuntimeMaxSec=180 "
            f"{properties[policy]} -- /bin/sleep 180")
        self.assertEqual(self._property(unit, "CollectMode"), mode)
        return unit

    def _crash_generation(self, unit, policy):
        if policy == "ip":
            return self._ip_generation(unit)
        if policy == "bind":
            return self._linked_generation(
                unit, {"cgroup_inet4_bind", "cgroup_inet6_bind"},
                "cgroup_sock_addr")
        return self._linked_generation(
            unit, {"cgroup_inet_ingress", "cgroup_inet_egress"},
            "cgroup_skb")

    def _assert_failed_retained(self, unit, generation, path, policy):
        self._wait(lambda: self._property(unit, "ActiveState") == "failed",
                   f"{unit} did not enter failed state")
        self.assertEqual(self._property(unit, "LoadState"), "loaded")
        self.assertEqual(self._property(unit, "Result"), "signal")
        self.assertEqual(self._property(unit, "MainPID"), "0")
        self._wait(
            lambda: self._run(
                f"if [ -e {path} ]; then echo present; else echo absent; fi"
            ).strip() == "absent",
            f"Cgroup not removed for {unit}")

        for kind, key in (("prog", "programs"), ("map", "maps")):
            live = {r["id"] for r in self._json(f"bpftool -j {kind} show")}
            self.assertTrue(generation[key] <= live, (unit, key, generation))

        refs = self._pid1_bpf_refs()
        if policy == "ip":
            self.assertTrue(generation["programs"] <= refs["prog_id"], unit)
            self.assertTrue(generation["maps"] <= refs["map_id"], unit)

        if generation["links"]:
            def detached():
                live = {r["id"]: r for r in self._json("bpftool -j link show")}
                return all(link in live and live[link]["cgroup_id"] == 0
                           for link in generation["links"])

            self._wait(detached, f"Links not retained detached: {generation}")
            self.assertTrue(generation["links"] <= refs["link_id"], unit)

    def test_crash_collection(self):
        for policy in ("ip", "bind", "iface"):
            for mode in ("inactive", "inactive-or-failed"):
                unit = self._start_crash_unit(policy, mode)
                generation = self._crash_generation(unit, policy)
                self.assertRegex(generation["invocation"], r"^[0-9a-f]{32}$")
                path = shlex.quote(
                    "/sys/fs/cgroup" + self._property(unit, "ControlGroup"))

                self._run(
                    "systemctl kill --kill-whom=main --signal=SIGKILL " + unit)

                # A unique name and one activation isolate this crash's journal.
                def signal_failure():
                    out = self._run(f"journalctl -b -u {unit} --no-pager -o cat")
                    return ("status=9/KILL" in out
                            and "Failed with result 'signal'" in out)

                self._wait(signal_failure, f"No SIGKILL result for {unit}")

                if mode == "inactive":
                    self._assert_failed_retained(unit, generation, path, policy)
                    self._run(f"systemctl reset-failed {unit}")

                self._wait(
                    lambda: self._property(unit, "LoadState") == "not-found",
                    f"{unit} was not collected")
                self.assertEqual(self._property(unit, "ActiveState"), "inactive")
                self._assert_linked_released(generation)
                self._wait(
                    lambda: self._run(
                        f"if [ -e {path} ]; then echo present; else echo absent; fi"
                    ).strip() == "absent",
                    f"Cgroup not removed for {unit}")

                refs = self._pid1_bpf_refs()
                for key, field in (("programs", "prog_id"), ("maps", "map_id"),
                                   ("links", "link_id")):
                    self.assertFalse(generation[key] & refs[field], (unit, key))

    def _live_generation(self, unit):
        bind = self._linked_generation(
            unit, {"cgroup_inet4_bind", "cgroup_inet6_bind"}, "cgroup_sock_addr")
        iface = self._linked_generation(
            unit, {"cgroup_inet_ingress", "cgroup_inet_egress"}, "cgroup_skb")
        for key in ("pid", "cgid", "invocation"):
            self.assertEqual(bind[key], iface[key], key)
        self.assertRegex(bind["invocation"], r"^[0-9a-f]{32}$")
        for key in ("attachments", "programs", "maps", "links"):
            bind[key] |= iface[key]
        return bind

    def _cleanup_live_unit(self, unit, script):
        self._cleanup_unit(unit)
        self._run(
            f"rm -f -- /run/systemd/system/{unit} {script} && "
            f"rm -rf -- /run/systemd/system.control/{unit}.d && "
            "systemctl daemon-reload")
        self._wait(
            lambda: self._property(unit, "LoadState") == "not-found",
            f"Live test fixture {unit} not removed")

    def _live_probe(self, unit, script, port, allowed):
        marker = "live-probe-" + uuid.uuid4().hex
        probe = (
            f'echo "{marker} begin"; '
            f'LC_ALL=C systemd-socket-activate -l 127.0.0.1:{port} '
            '/bin/true & pid=$!; sleep 2; '
            'if kill -0 "$pid" 2>/dev/null; then '
            'kill "$pid" || exit 1; wait "$pid" 2>/dev/null; rc=0; '
            'else wait "$pid"; rc=$?; fi; '
            f'echo "{marker} exit=$rc"; exit "$rc"'
        )
        self._run("printf '%s\\n' " + shlex.quote(probe) + " > " + script)
        status, out = self.target.run(f"systemctl reload {unit}", timeout=30)
        self.assertEqual(status, 0 if allowed else 1, out)

        def journal():
            out = self._run(f"journalctl -b -u {unit} --no-pager -o cat")
            if marker + " exit=" not in out:
                return None
            self.assertIn(marker + " begin", out)
            lines = out.splitlines()
            start = lines.index(marker + " begin")
            end = next(i for i, line in enumerate(lines)
                       if line.startswith(marker + " exit="))
            self.assertLess(start, end)
            return "\n".join(lines[start:end + 1])

        out = self._wait(journal, f"No fresh probe result for {unit}")
        self.assertEqual(out.splitlines()[-1],
                         f"{marker} exit={0 if allowed else 1}")
        if allowed:
            self.assertIn(f"Listening on 127.0.0.1:{port} as", out)
        else:
            self.assertIn(
                f"Failed to listen on 127.0.0.1:{port}: Operation not permitted",
                out)
        self.assertEqual(self._property(unit, "ActiveState"), "active")

    def test_live_policy_replacement(self):
        self._assert_bind_probe(
            self._run("/bin/sh -c " + shlex.quote(self._bind_probe_command())),
            restricted=False)
        name = "e2bpf-live-" + uuid.uuid4().hex[:12]
        unit = name + ".service"
        script = "/run/" + name + ".sh"
        path = "/run/systemd/system/" + unit
        self.assertEqual(self._property(unit, "LoadState"), "not-found")
        self._run(f"test ! -e {path} && test ! -e {script} && "
                  f"test ! -e /run/systemd/system.control/{unit}.d")
        self.addCleanup(self._cleanup_live_unit, unit, script)
        config = (
            "[Service]\nType=exec\nExecStart=/bin/sleep 300\n"
            f"ExecReload=/bin/sh {script}\n"
            "SocketBindDeny=any\nRestrictNetworkInterfaces=lo\n"
            "Restart=no\nRuntimeMaxSec=300\n")
        self._run("printf '%s' " + shlex.quote(config) + " > " + path)
        self._run("systemctl daemon-reload")
        self._run(f"systemctl start {unit}")

        first = self._live_generation(unit)
        self._live_probe(unit, script, 18080, allowed=False)

        self._run(f"systemctl set-property --runtime {unit} CPUWeight=50")
        self.assertEqual(self._property(unit, "CPUWeight"), "50")
        second = self._live_generation(unit)
        for key in ("pid", "cgid", "invocation"):
            self.assertEqual(first[key], second[key], key)
        self._assert_linked_released(first)
        self._live_probe(unit, script, 18080, allowed=False)

        self._run(f"systemctl set-property --runtime {unit} "
                  "SocketBindAllow=ipv4:tcp:18080 CPUWeight=100")
        self.assertEqual(self._property(unit, "CPUWeight"), "100")
        third = self._live_generation(unit)
        for key in ("pid", "cgid", "invocation"):
            self.assertEqual(first[key], third[key], key)
        self._assert_linked_released(second)
        self._live_probe(unit, script, 18080, allowed=True)
        self._live_probe(unit, script, 18081, allowed=False)
        self._live_probe(unit, script, 18080, allowed=True)
        self.assertEqual(third, self._live_generation(unit))

        self._run(f"systemctl stop {unit}")
        self._assert_linked_released(third)
        self.assertEqual(self._property(unit, "MainPID"), "0")
