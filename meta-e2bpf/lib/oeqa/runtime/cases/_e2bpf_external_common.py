# SPDX-License-Identifier: MIT
"""Shared helpers for isolated external BPF lifecycle runtime tests."""

import json
import re
import shlex
import time
import uuid


class ExternalLifecycleFixture:
    """Plain mixin: the OEQA test class supplies target and assertions."""

    PROVIDER = "netguard-load.service"
    PIN_DIR = "/sys/fs/bpf/netguard"
    PROG_PIN = PIN_DIR + "/netguard_connect4"
    MAP_PIN = PIN_DIR + "/netguard_cfg"
    HOOK = "cgroup_inet4_connect"
    PORTS = (8080, 8081)

    def _run(self, command):
        status, out = self.target.run(command, timeout=30)
        self.assertEqual(status, 0, f"{command}: status={status}; {out}")
        return out

    def _wait(self, check, message, seconds=15):
        deadline = time.monotonic() + seconds
        while True:
            result = check()
            if result:
                return result
            if time.monotonic() >= deadline:
                self.fail(message)
            time.sleep(0.25)

    def _json(self, command):
        # A failed enumeration is never interpreted as an empty inventory.
        # Retry the observed transient bpftool status 255, but require
        # a successful command and valid JSON before accepting any result.
        for attempt in range(3):
            status, out = self.target.run(command, timeout=30)
            if status == 0:
                try:
                    return json.loads(out)
                except ValueError as exc:
                    self.fail(f"{command}: invalid JSON: {exc}; {out}")
            if status != 255 or attempt == 2:
                self.fail(f"{command}: status={status}; {out}")
            time.sleep(0.25)

    def _rows(self, command):
        rows = self._json(command)
        self.assertIsInstance(rows, list, f"{command}: {rows}")
        self.assertTrue(all(isinstance(row, dict) for row in rows), rows)
        return rows

    def _inventory(self, kind):
        return {int(row["id"]): row for row in
                self._rows(f"bpftool -j {kind} show")}

    def _pinned(self, kind, path):
        obj = self._json(f"bpftool -j {kind} show pinned {shlex.quote(path)}")
        if isinstance(obj, list):
            self.assertEqual(len(obj), 1, obj)
            obj = obj[0]
        self.assertIsInstance(obj, dict, obj)
        self.assertIn("id", obj)
        return obj

    def _property(self, unit, prop):
        return self._run(
            f"systemctl show {shlex.quote(unit)} -p {prop} --value"
        ).strip()

    def _new_unit(self, label):
        unit = f"e2bpf-ext-{label}-{uuid.uuid4().hex[:12]}.service"
        self.assertEqual(self._property(unit, "LoadState"), "not-found")
        self.addCleanup(self._cleanup_unit, unit)
        return unit

    def _cleanup_unit(self, unit):
        # Only touch the unique name that the test reserved.
        if self._property(unit, "LoadState") != "not-found":
            self.target.run(f"systemctl stop {shlex.quote(unit)}", timeout=30)
            self.target.run(f"systemctl reset-failed {shlex.quote(unit)}",
                            timeout=30)
        self._wait(lambda: self._property(unit, "LoadState") == "not-found",
                   f"{unit} was not collected")

    def _pid1_refs(self):
        def read():
            self._run("test -r /proc/1/fdinfo/1 -o -d /proc/1/fdinfo")
            status, out = self.target.run(
                "grep -h -E '^(prog_id|map_id|link_id):' "
                "/proc/1/fdinfo/* 2>/dev/null", timeout=30)
            if status == 2:  # an FD can disappear during the enumeration
                return None
            self.assertIn(status, (0, 1), out)
            refs = {"prog_id": set(), "map_id": set(), "link_id": set()}
            for line in out.splitlines():
                field, value = line.split(":", 1)
                refs[field].add(int(value.strip()))
            # The dict itself is truthy even when all reference sets are empty.
            return refs
        return self._wait(read, "Cannot enumerate PID 1 BPF references")

    def _links_for(self, program):
        return {i: row for i, row in self._inventory("link").items()
                if row.get("prog_id") == program}

    def _assert_no_pid1_refs(self, generation):
        refs = self._pid1_refs()
        self.assertNotIn(generation["program"], refs["prog_id"], refs)
        self.assertNotIn(generation["map"], refs["map_id"], refs)
        self.assertFalse(set(self._links_for(generation["program"])) &
                         refs["link_id"], refs)

    def _global_attachments(self, program):
        tree = self._rows("bpftool -j cgroup tree")
        return [(node["cgroup"], row) for node in tree
                for row in node["programs"] if row["id"] == program]

    def _start_listeners(self):
        for port in self.PORTS:
            status, out = self.target.run(
                f"ld-connect 127.0.0.1 {port}", timeout=15)
            self.assertEqual(status, 111,
                             f"Port {port} is not free: {status}; {out}")
            unit = self._new_unit(f"listen-{port}")
            command = (
                f"exec systemd-socket-activate -l 127.0.0.1:{port} "
                "--inetd --accept /bin/cat")
            self._run(
                f"systemd-run --unit={unit} -p Type=exec -p Restart=no "
                "-p CollectMode=inactive-or-failed -p RuntimeMaxSec=300 "
                "-- /bin/sh -c " + shlex.quote(command))
            def ready():
                log = self._run(f"journalctl -b -u {unit} -o cat --no-pager")
                return (self._property(unit, "ActiveState") == "active" and
                        f"Listening on 127.0.0.1:{port} " in log)
            self._wait(ready, f"Listener {unit} not ready")
            self._assert_unrestricted(port)

    def _assert_unrestricted(self, port):
        status, out = self.target.run(
            f"ld-connect 127.0.0.1 {port}", timeout=15)
        self.assertEqual(status, 0, f"Unrestricted port {port}: {out}")
        self.assertIn("connected", out.splitlines())

    def _start_provider(self):
        self.assertEqual(self._property(self.PROVIDER, "ActiveState"),
                         "inactive", "Provider already owned by another user")
        self._run(f"test ! -e {self.PIN_DIR}")
        self._provider_owned = True
        self._provider_unpinned = False
        self.addCleanup(self._cleanup_provider)
        self._run(f"systemctl start {self.PROVIDER}")
        self.assertEqual(self._property(self.PROVIDER, "ActiveState"), "active")
        self.assertEqual(self._property(self.PROVIDER, "SubState"), "exited")
        self.assertEqual(self._property(self.PROVIDER, "MainPID"), "0")
        self.assertEqual(self._property(self.PROVIDER, "Result"), "success")
        generation = self._provider_generation()
        self._owned_generation = generation
        self.assertFalse(self._global_attachments(generation["program"]),
                         generation)
        self.assertFalse(self._links_for(generation["program"]), generation)
        self._assert_no_pid1_refs(generation)
        return generation

    def _provider_generation(self):
        prog = self._pinned("prog", self.PROG_PIN)
        policy = self._pinned("map", self.MAP_PIN)
        self.assertEqual(prog.get("type"), "cgroup_sock_addr", prog)
        self.assertEqual(policy.get("type"), "array", policy)
        self.assertIn(policy["id"], prog.get("map_ids", []), prog)
        self.assertIn(prog["id"], self._inventory("prog"))
        self.assertIn(policy["id"], self._inventory("map"))
        return {"program": prog["id"], "map": policy["id"]}

    def _stop_provider_pins(self, fallback_cleanup=False):
        self.assertTrue(getattr(self, "_provider_owned", False),
                        "Provider not owned by this test")
        if not getattr(self, "_provider_unpinned", False):
            self._run(f"systemctl stop {self.PROVIDER}")
            self.assertEqual(self._property(self.PROVIDER, "ActiveState"),
                             "inactive")
            if fallback_cleanup:
                # A failed oneshot may not execute ExecStop. These exact
                # paths were absent before the test.
                self._run(f"rm -f -- {self.PROG_PIN} {self.MAP_PIN}; "
                          f"if test -d {self.PIN_DIR}; "
                          f"then rmdir {self.PIN_DIR}; fi")
            self._run(f"test ! -e {self.PIN_DIR}")
            self._provider_unpinned = True

    def _cleanup_provider(self):
        if not getattr(self, "_provider_owned", False):
            return
        self._stop_provider_pins(fallback_cleanup=True)
        self._provider_owned = False
        if getattr(self, "_owned_generation", None):
            self._assert_released(self._owned_generation,
                                  getattr(self, "_owned_links", set()))

    def _new_probe_gate(self):
        gate = "/run/e2bpf-ext-probe-" + uuid.uuid4().hex
        self._run("test ! -e " + shlex.quote(gate))
        self.addCleanup(self._run, "rm -f -- " + shlex.quote(gate))
        return gate

    def _probe_command(self, marker):
        return "; ".join(
            f'echo "{marker} port={port} begin"; '
            f'LC_ALL=C ld-connect 127.0.0.1 {port}; '
            f'echo "{marker} port={port} exit=$?"'
            for port in self.PORTS)

    def _start_consumer(self, pin=None, collect_mode="inactive-or-failed",
                        probe_gate=None):
        self.assertIn(collect_mode, ("inactive", "inactive-or-failed"))
        unit = self._new_unit("consumer")
        marker = "probe-" + uuid.uuid4().hex
        probe = self._probe_command(marker)
        if probe_gate is not None:
            # The host opens the unique gate only after checking that the
            # provider stopped. The fresh marker prevents stale journal reads.
            probe += ("; while ! test -e " + shlex.quote(probe_gate) +
                      "; do sleep 1; done; " +
                      self._probe_command(marker + "-after"))
        probe += "; exec sleep 240"
        pin = self.PROG_PIN if pin is None else pin
        self._run(
            f"systemd-run --unit={unit} -p Type=exec -p Restart=no "
            f"-p CollectMode={collect_mode} -p RuntimeMaxSec=240 "
            f"-p BPFProgram=connect4:{shlex.quote(pin)} "
            "-- /bin/sh -c " + shlex.quote(probe))
        return unit, marker

    def _consumer_identity(self, unit):
        self.assertEqual(self._property(unit, "ActiveState"), "active")
        pid = int(self._property(unit, "MainPID"))
        self.assertGreater(pid, 0)
        invocation = self._property(unit, "InvocationID")
        self.assertRegex(invocation, r"^[0-9a-f]{32}$")
        cg = self._property(unit, "ControlGroup")
        self.assertTrue(cg.startswith("/"), cg)
        path = "/sys/fs/cgroup" + cg
        return {"pid": pid, "invocation": invocation, "path": path,
                "cgid": int(self._run("stat -c '%i' " + shlex.quote(path)))}

    def _assert_attachment(self, identity, generation):
        rows = self._rows("bpftool -j cgroup show " +
                          shlex.quote(identity["path"]))
        expected = [(self.HOOK, generation["program"])]
        actual = [(row["attach_type"], row["id"]) for row in rows
                  if row["attach_type"] == self.HOOK]
        self.assertEqual(actual, expected, rows)
        links = self._links_for(generation["program"])
        refs = self._pid1_refs()
        # Support either legacy program FD ownership or a later link-backed
        # implementation, provided the actual cgroup attachment is correct.
        matching = {i for i, row in links.items()
                    if row.get("cgroup_id") == identity["cgid"]
                    and row.get("attach_type") == self.HOOK}
        self.assertTrue(generation["program"] in refs["prog_id"] or
                        bool(matching & refs["link_id"]),
                        f"identity={identity}; links={links}; refs={refs}")
        self._owned_links = getattr(self, "_owned_links", set()) | set(links)
        return set(links)

    def _probe_results(self, identity, marker):
        def read():
            out = self._run("journalctl -b _SYSTEMD_INVOCATION_ID=" +
                            identity["invocation"] + " --no-pager -o cat")
            if all(re.search(rf"(?m)^{marker} port={port} exit=\d+\r?$", out)
                   for port in self.PORTS):
                return out
            return None
        return self._wait(read, f"No fresh probe results: {identity}")

    def _assert_probe(self, log, marker, port, allowed):
        lines = log.splitlines()
        begin = f"{marker} port={port} begin"
        self.assertIn(begin, lines, log)
        start = lines.index(begin)
        prefix = f"{marker} port={port} exit="
        end = next((i for i in range(start + 1, len(lines))
                    if lines[i].startswith(prefix)), None)
        self.assertIsNotNone(end, log)
        self.assertEqual(lines[end], prefix + ("0" if allowed else "13"), log)
        body = lines[start + 1:end]
        if allowed:
            self.assertIn("connected", body, log)
        else:
            self.assertRegex("\n".join(body), r"(?m)^errno=(1|13)\s", log)

    def _assert_released(self, generation, links):
        retained = {}
        def released():
            retained.clear()
            retained["program"] = generation["program"] in self._inventory("prog")
            retained["map"] = generation["map"] in self._inventory("map")
            live_links = self._links_for(generation["program"])
            retained["links"] = set(links) & set(self._inventory("link"))
            retained["links"].update(live_links)
            refs = self._pid1_refs()
            retained["pid1_program"] = generation["program"] in refs["prog_id"]
            retained["pid1_map"] = generation["map"] in refs["map_id"]
            retained["pid1_links"] = set(links) & refs["link_id"]
            return not any(retained.values())
        try:
            self._wait(released, "External BPF objects not released")
        except AssertionError as exc:
            self.fail(f"{exc}; generation={generation}; retained={retained}")
