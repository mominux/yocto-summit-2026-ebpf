# SPDX-License-Identifier: MIT
"""External systemd BPFProgram= lifecycle characterization."""

import shlex

from oeqa.runtime.case import OERuntimeTestCase

from _e2bpf_external_common import ExternalLifecycleFixture


class E2bpfExternalLifecycle(ExternalLifecycleFixture, OERuntimeTestCase):
    def test_provider_consumer_lifecycle(self):
        """EXT01–03: separate provider pins, consumer attachment and release."""
        self._start_listeners()
        generation = self._start_provider()
        unit, marker = self._start_consumer()
        identity = self._consumer_identity(unit)
        self._assert_attachment(identity, generation)
        log = self._probe_results(identity, marker)
        self._assert_probe(log, marker, 8080, allowed=False)
        self._assert_probe(log, marker, 8081, allowed=True)

        self._cleanup_unit(unit)
        self._wait(
            lambda: self.target.run(
                "test ! -e " + identity["path"], timeout=15)[0] == 0,
            f"Consumer cgroup retained: {identity}")
        self.assertEqual(self._provider_generation(), generation)
        self.assertEqual(self._property(self.PROVIDER, "ActiveState"), "active")
        self.assertFalse(self._global_attachments(generation["program"]))
        self.assertFalse(self._links_for(generation["program"]))
        self._assert_no_pid1_refs(generation)

        self._cleanup_provider()
        for port in self.PORTS:
            self._assert_unrestricted(port)


    def test_crash_collection(self):
        """EXT05: compare retained failed units and automatic collection."""
        self._start_listeners()
        generation = self._start_provider()

        for mode in ("inactive", "inactive-or-failed"):
            unit, marker = self._start_consumer(collect_mode=mode)
            self.assertEqual(self._property(unit, "CollectMode"), mode)
            identity = self._consumer_identity(unit)
            self._assert_attachment(identity, generation)
            log = self._probe_results(identity, marker)
            self._assert_probe(log, marker, 8080, allowed=False)
            self._assert_probe(log, marker, 8081, allowed=True)

            self._run(
                f"systemctl kill --kill-whom=main --signal=SIGKILL {unit}")
            if mode == "inactive":
                self._wait(
                    lambda: self._property(unit, "ActiveState") == "failed",
                    f"{unit} did not enter failed state")
                self.assertEqual(self._property(unit, "LoadState"), "loaded")
                self.assertEqual(self._property(unit, "MainPID"), "0")
                self.assertEqual(self._property(unit, "Result"), "signal")
                self.assertEqual(self._property(unit, "ExecMainStatus"), "9")
            else:
                # No reset-failed or stop before this assertion.
                self._wait(
                    lambda: self._property(unit, "LoadState") == "not-found",
                    f"{unit} was not automatically collected")

            self._wait(
                lambda: self.target.run(
                    "test ! -e " + identity["path"], timeout=15)[0] == 0,
                f"Crash left cgroup present: {identity}")
            self.assertFalse(self._global_attachments(generation["program"]))
            self.assertEqual(self._provider_generation(), generation)
            self.assertEqual(self._property(self.PROVIDER, "ActiveState"),
                             "active")

            if mode == "inactive":
                # Retention is an observation, not a version-independent
                # requirement: newer systemd may release references earlier.
                refs = self._pid1_refs()
                links = set(self._links_for(generation["program"]))
                if getattr(self, "logger", None):
                    self.logger.info(
                        "Failed unit %s: program_fd=%s map_fd=%s links=%s",
                        unit, generation["program"] in refs["prog_id"],
                        generation["map"] in refs["map_id"], sorted(links))
                self._run(f"systemctl reset-failed {unit}")
                self._wait(
                    lambda: self._property(unit, "LoadState") == "not-found",
                    f"{unit} retained after reset-failed")

            self.assertEqual(self._provider_generation(), generation)
            self.assertFalse(self._global_attachments(generation["program"]))
            self.assertFalse(self._links_for(generation["program"]))
            self._assert_no_pid1_refs(generation)

            # Manager messages survive collection, even when unit
            # properties have already been discarded.
            def crash_log():
                out = self._run(f"journalctl -b -u {unit} -o cat --no-pager")
                if ("status=9/KILL" in out and
                        "Failed with result 'signal'" in out):
                    return out
                return None

            self._wait(crash_log, f"No SIGKILL failure journal for {unit}")

        self._cleanup_provider()
        for port in self.PORTS:
            self._assert_unrestricted(port)


    def test_unpin_lifetime(self):
        """EXT06: unpin while attached, then release the final references."""
        self._start_listeners()
        generation = self._start_provider()
        gate = self._new_probe_gate()
        unit, marker = self._start_consumer(probe_gate=gate)
        identity = self._consumer_identity(unit)
        links = self._assert_attachment(identity, generation)
        log = self._probe_results(identity, marker)
        self._assert_probe(log, marker, 8080, allowed=False)
        self._assert_probe(log, marker, 8081, allowed=True)

        # Verify the actual provider ExecStop removed the pins; do not
        # silently remove them ourselves in this test checkpoint.
        self._stop_provider_pins()
        self.assertEqual(self._consumer_identity(unit), identity)
        programs = self._inventory("prog")
        maps = self._inventory("map")
        self.assertIn(generation["program"], programs)
        self.assertIn(generation["map"], maps)
        self.assertIn(generation["map"],
                      programs[generation["program"]].get("map_ids", []))
        self.assertEqual(self._assert_attachment(identity, generation), links)

        # Trigger new TCP probes in the same running consumer only after
        # the provider stopped and its pin directory disappeared.
        self._run("touch " + gate)
        after = marker + "-after"
        log = self._probe_results(identity, after)
        self._assert_probe(log, after, 8080, allowed=False)
        self._assert_probe(log, after, 8081, allowed=True)
        self.assertEqual(self._consumer_identity(unit), identity)
        self.assertEqual(self._assert_attachment(identity, generation), links)

        self._cleanup_unit(unit)
        self._wait(
            lambda: self.target.run(
                "test ! -e " + identity["path"], timeout=15)[0] == 0,
            f"Consumer cgroup retained: {identity}")
        self._cleanup_provider()
        for port in self.PORTS:
            self._assert_unrestricted(port)

    def _assert_failed_attach_characterization(self, pin, warning_parts):
        """Record the v255 fail-open outcome, not a security acceptance test."""
        unit, marker = self._start_consumer(pin=pin)
        identity = self._consumer_identity(unit)
        self.assertEqual(self._property(unit, "Result"), "success")

        def manager_warning():
            out = self._run(
                f"journalctl -b -u {unit} _PID=1 -o cat --no-pager")
            # Require all diagnostic fragments on one manager log line;
            # do not confuse consumer output with an attachment warning.
            return next((line for line in out.splitlines()
                         if all(part.lower() in line.lower()
                                for part in warning_parts)), None)

        warning = self._wait(manager_warning,
                             f"No expected BPF attachment diagnostic: {unit}; "
                             f"expected={warning_parts}")
        # Linux 6.6 bpftool cgroup show exits successfully without emitting
        # JSON when no programs are attached. A rooted tree query emits a
        # valid JSON array even when no cgroup has an attachment.
        tree = self._rows("bpftool -j cgroup tree " +
                          shlex.quote(identity["path"]))
        rows = [row for node in tree if node["cgroup"] == identity["path"]
                for row in node["programs"]]
        self.assertFalse([row for row in rows
                          if row["attach_type"] == self.HOOK], tree)
        log = self._probe_results(identity, marker)
        for port in self.PORTS:
            self._assert_probe(log, marker, port, allowed=True)
        self.assertEqual(self._consumer_identity(unit), identity)
        if getattr(self, "logger", None):
            self.logger.info(
                "Observed fail-open: %s pin=%s; both TCP probes connected; %s",
                unit, pin, warning)

        self._cleanup_unit(unit)
        self._wait(
            lambda: self.target.run(
                "test ! -e " + shlex.quote(identity["path"]), timeout=15)[0] == 0,
            f"Consumer cgroup retained: {identity}")

    def test_missing_pinned_program(self):
        """EXT08: missing program leaves consumer running without its policy."""
        self.assertEqual(self._property(self.PROVIDER, "ActiveState"),
                         "inactive", "Provider already owned by another user")
        self._run(f"test ! -e {self.PIN_DIR}")
        self._start_listeners()
        self._assert_failed_attach_characterization(
            self.PROG_PIN, ("foreign program", self.PROG_PIN, "does not exist"))
        self.assertEqual(self._property(self.PROVIDER, "ActiveState"),
                         "inactive")
        self._run(f"test ! -e {self.PIN_DIR}")
        for port in self.PORTS:
            self._assert_unrestricted(port)

    def test_invalid_pinned_object(self):
        """EXT08: a pinned map is not a valid connect4 program."""
        self._start_listeners()
        generation = self._start_provider()
        self._assert_failed_attach_characterization(
            self.MAP_PIN, ("attaching foreign BPF program", "invalid argument"))
        self.assertEqual(self._property(self.PROVIDER, "ActiveState"), "active")
        self.assertEqual(self._provider_generation(), generation)
        self.assertFalse(self._global_attachments(generation["program"]))
        self.assertFalse(self._links_for(generation["program"]))
        # An attempted attachment may retain the map FD while the Unit is
        # alive. Require release only after collection, before provider stop.
        self._assert_no_pid1_refs(generation)
        self._cleanup_provider()
        for port in self.PORTS:
            self._assert_unrestricted(port)
