# SPDX-License-Identifier: MIT
"""Opt-in strict external BPF policy regression tests (EXT04 and EXT07)."""

import shlex
import uuid

from oeqa.runtime.case import OERuntimeTestCase

from _e2bpf_external_common import ExternalLifecycleFixture


class E2bpfExternalRegression(ExternalLifecycleFixture, OERuntimeTestCase):
    def _check_policy(self, identity, marker, generation, blocked_port):
        # A rooted tree emits valid JSON even with zero attachments on 6.6.
        tree = self._rows("bpftool -j cgroup tree " +
                          shlex.quote(identity["path"]))
        attached = [row["id"] for node in tree
                    if node["cgroup"] == identity["path"]
                    for row in node["programs"]
                    if row["attach_type"] == self.HOOK]
        log = self._probe_results(identity, marker)
        refs = self._pid1_refs()
        detail = (f"identity={identity}; expected={generation}; "
                  f"attached={attached}; pid1_refs={refs}; probes={log}")
        if getattr(self, "logger", None):
            self.logger.info("External policy checkpoint: %s", detail)
        self.assertEqual(attached, [generation["program"]], detail)
        links = self._assert_attachment(identity, generation)
        for port in self.PORTS:
            self._assert_probe(log, marker, port, allowed=port != blocked_port)
        return links

    def _finish_consumer(self, unit, identity, generation):
        self._cleanup_unit(unit)
        self._wait(lambda: self.target.run(
            "test ! -e " + shlex.quote(identity["path"]), timeout=15)[0] == 0,
            f"Consumer cgroup retained: {identity}")
        self.assertEqual(self._property(self.PROVIDER, "ActiveState"), "active")
        self.assertEqual(self._provider_generation(), generation)
        self.assertFalse(self._global_attachments(generation["program"]))
        self.assertFalse(self._links_for(generation["program"]))
        self._assert_no_pid1_refs(generation)

    def _fresh_control(self, generation, blocked_port):
        unit, marker = self._start_consumer()
        identity = self._consumer_identity(unit)
        self._check_policy(identity, marker, generation, blocked_port)
        self._finish_consumer(unit, identity, generation)
        if getattr(self, "logger", None):
            self.logger.info("Fresh consumer control passed: %s", generation)

    def _final_cleanup(self):
        self._cleanup_provider()
        for port in self.PORTS:
            self._assert_unrestricted(port)

    def test_restart_preserves_policy(self):
        """EXT04: an in-place service restart must not lose its policy."""
        self._start_listeners()
        generation = self._start_provider()
        unit, marker = self._start_consumer()
        before = self._consumer_identity(unit)
        self._check_policy(before, marker, generation, 8080)

        self._run("systemctl restart " + shlex.quote(unit))
        after = self._consumer_identity(unit)
        self.assertNotEqual(before["invocation"], after["invocation"])
        self.assertEqual(before["path"], after["path"])
        self.assertEqual(self._provider_generation(), generation)
        if getattr(self, "logger", None):
            self.logger.info("Restart before=%s after=%s recreated_cgroup=%s",
                             before, after, before["cgid"] != after["cgid"])
        # The command and marker are reused, but the invocation filter
        # guarantees the new process's results, not the pre-restart journal.
        failure = None
        try:
            self._check_policy(after, marker, generation, 8080)
        except AssertionError as exc:
            failure = str(exc)
        self._finish_consumer(unit, after, generation)
        self._fresh_control(generation, 8080)
        self._final_cleanup()
        if failure is not None:
            self.fail(f"EXT04 restart policy regression: {failure}")

    def _start_live_consumer(self, gate):
        unit = self._new_unit("live")
        marker = "probe-" + uuid.uuid4().hex
        command = (self._probe_command(marker) +
                   "; while ! test -e " + shlex.quote(gate) +
                   "; do sleep 1; done; " +
                   self._probe_command(marker + "-after") +
                   "; exec sleep 240")
        self._run(
            f"systemd-run --unit={unit} -p Type=exec -p Restart=no "
            "-p CollectMode=inactive-or-failed -p RuntimeMaxSec=240 "
            f"-p CPUWeight=100 -p BPFProgram=connect4:{self.PROG_PIN} "
            "-- /bin/sh -c " + shlex.quote(command))
        return unit, marker

    def _direct_policy_ids(self, identity):
        tree = self._rows("bpftool -j cgroup tree " +
                          shlex.quote(identity["path"]))
        return [row["id"] for node in tree
                if node["cgroup"] == identity["path"]
                for row in node["programs"]
                if row["attach_type"] == self.HOOK]

    def _set_weight(self, unit, weight):
        self._run(f"systemctl set-property --runtime {unit} CPUWeight={weight}")
        self.assertEqual(self._property(unit, "CPUWeight"), str(weight))

    def _cleanup_live_unit(self, unit):
        self._cleanup_unit(unit)
        # Only this UUID-named, test-owned transient unit's runtime
        # drop-ins may be removed, and only after collection. Do not
        # daemon-reload or remove anything belonging to another unit.
        for directory in ("/run/systemd/transient", "/run/systemd/system.control",
                          "/run/systemd/system"):
            path = shlex.quote(f"{directory}/{unit}.d")
            self._run(f"if test -d {path}; then rm -rf -- {path}; fi")
            self._run("test ! -e " + path)

    def _release_old_generations(self, generations):
        for generation, links in generations:
            self._assert_released(generation, links)

    def test_live_policy_replacement(self):
        """EXT07: re-realization must replace rather than stack policies.

        This is a project requirement, not an upstream BPFProgram= promise.
        """
        # Map ABI: u16 native-endian, tested on little-endian qemuarm64.
        self.assertEqual(self._run("uname -m").strip(), "aarch64")
        self._start_listeners()
        obsolete = []
        # Register before provider cleanup, so LIFO releases the consumer
        # and provider first, including on an assertion failure.
        self.addCleanup(self._release_old_generations, obsolete)
        first = self._start_provider()
        gate = self._new_probe_gate()
        unit, marker = self._start_live_consumer(gate)
        self.addCleanup(self._cleanup_live_unit, unit)
        identity = self._consumer_identity(unit)
        old_links = self._check_policy(identity, marker, first, 8080)
        obsolete.append((first, old_links))

        self._set_weight(unit, 50)
        self.assertEqual(self._consumer_identity(unit), identity)
        self.assertEqual(self._direct_policy_ids(identity), [first["program"]])
        old_links.update(self._assert_attachment(identity, first))

        # Keep the original consumer alive while replacing the provider's
        # pins. Never detach or manually change the old program/map.
        self._stop_provider_pins()
        self.assertEqual(self._consumer_identity(unit), identity)
        self.assertEqual(self._direct_policy_ids(identity), [first["program"]])

        # Reuse the original provider cleanup registration; registering a
        # second provider cleanup now would run before consumer cleanup.
        self._provider_unpinned = False
        self._run(f"systemctl start {self.PROVIDER}")
        self.assertEqual(self._property(self.PROVIDER, "ActiveState"), "active")
        second = self._provider_generation()
        self._owned_generation = second
        self.assertNotEqual(first["program"], second["program"])
        self.assertNotEqual(first["map"], second["map"])
        self.assertFalse(self._global_attachments(second["program"]))

        # Set the NEW map's blocked port to 8081 (0x1f91 little endian).
        self._run(f"bpftool map update pinned {self.MAP_PIN} "
                  "key hex 00 00 00 00 value hex 91 1f")
        self.assertEqual(self._provider_generation(), second)
        self.assertEqual(self._consumer_identity(unit), identity)

        # Re-realize the same live cgroup, as in the manual experiment.
        self._set_weight(unit, 100)
        self.assertEqual(self._consumer_identity(unit), identity)
        self._run("touch " + shlex.quote(gate))
        failure = None
        try:
            self._check_policy(identity, marker + "-after", second, 8081)
            self.assertEqual(self._consumer_identity(unit), identity)
            self._assert_released(first, old_links)
        except AssertionError as exc:
            failure = str(exc)

        self._finish_consumer(unit, identity, second)
        self._cleanup_live_unit(unit)
        self._assert_released(first, old_links)
        self._fresh_control(second, 8081)
        self._final_cleanup()
        if failure is not None:
            self.fail(f"EXT07 live policy replacement regression: {failure}")
