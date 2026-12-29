from unittest.mock import patch
from permanent_fixture import Lab
from wf01 import coordinator, supervisor
from wf01.controller import Controller


class Recovery(Lab):
    def test_identity_recovery_and_offsets(self):
        self.add()
        marker = coordinator.prepare_spec_run(self.store,"t_one","R",self.pol,self.cfg)
        self.bind_manager(marker)
        directory = self.streams(marker,[])
        (directory/"exit.json").unlink()
        started = supervisor.read_record(directory,"started")
        marker["fingerprint"] = started
        info = {"InvocationID":"a"*32,"ActiveState":"active"}
        proc = {k:started[k] for k in ("pid","boot_id","start_ticks","exe_sha256","argv_sha256")}
        for key in [None,"pid","boot_id","start_ticks","exe_sha256","argv_sha256"]:
            current = dict(proc)
            if key:
                current[key] = "changed"
            obs = supervisor.observe(marker,directory,info,proc=lambda _:current)
            immutable_changed = key in ("pid", "boot_id", "start_ticks")
            self.assertEqual(supervisor.recover(marker,obs),"uncertain" if immutable_changed else "resume")
            if key in ("exe_sha256", "argv_sha256"):
                self.assertEqual(supervisor.classify({}, obs), "supervision_lost")
        self.assertEqual(supervisor.recover(dict(marker,fingerprint=None),obs),"uncertain")
        self.assertEqual(supervisor.recover(marker,dict(obs,exit={"returncode":1})),"complete")
        (directory/"stdout").write_bytes(b'{"type":"turn.failed"')
        obs = supervisor.observe(marker,directory,info,proc=lambda _:proc,now=3)
        self.assertEqual(obs["stdout_offset"],0)
        with (directory/"stdout").open("ab") as stream:
            stream.write(b'}\n')
        marker["observed"] = obs
        self.assertEqual(supervisor.observe(marker,directory,info,proc=lambda _:proc,now=4)["terminal_at"],4)

    def test_launch_gap_restart_never_restarts(self):
        self.add()
        coordinator.prepare_spec_run(self.store,"t_one","R",self.pol,self.cfg)
        calls = []
        def unit(action,name):
            calls.append(action)
            return {"ActiveState":"inactive","InvocationID":""}
        ctl = Controller(self.cfg,unit=unit)
        ctl.startup()
        ctl.tick()
        state = self.state()
        self.assertEqual(state["tasks"]["t_one"]["stage"],"owner_decision")
        self.assertEqual(state["runs"]["R"]["status"],"uncertain")
        self.assertEqual(set(calls),{"show"})

    def test_failed_observation_preserves_worker(self):
        self.add()
        marker = coordinator.prepare_spec_run(self.store,"t_one","R",self.pol,self.cfg)
        self.bind_manager(marker)
        calls = []
        ctl = Controller(self.cfg, unit=lambda action,name: calls.append(action) or
                         dict(Id=name, ActiveState="active", InvocationID="a"*32),
                         observer=lambda *a,**kw: (_ for _ in ()).throw(OSError("observer unavailable")))
        ctl.tick()
        self.assertEqual(calls,["show"])
        self.assertEqual(self.state()["active"],["t_one","R"])

    def test_controller_reconnect_and_digest_without_new_unit(self):
        self.add()
        marker = coordinator.prepare_spec_run(self.store,"t_one","R",self.pol,self.cfg)
        self.bind_manager(marker)
        directory = self.streams(marker,[])
        (directory/"exit.json").unlink()
        started = supervisor.read_record(directory,"started")
        with self.store.locked() as state:
            state["runs"]["R"].update(status="running",fingerprint=started,observed={"seq":1,"silent_since":1,"beat_changed_at":1})
        calls = []
        def unit(action,name):
            calls.append(action)
            return {"Id":name,"ActiveState":"active","InvocationID":"a"*32,"MainPID":str(started["pid"])}
        def observe(marker,directory,info,**kw):
            return supervisor.observe(marker,directory,info,proc=lambda _:started,**kw)
        ctl = Controller(self.cfg,unit=unit,clock=lambda:86401,observer=observe)
        ctl.startup()
        (directory/"heartbeat.json").write_text('{"seq":2}')
        ctl.tick()
        state = self.state()
        self.assertEqual(state["runs"]["R"]["liveness"],"idle_silent")
        notices = [e["kind"] for e in state["outbox"].values()]
        self.assertIn("idle_silent",notices)
        self.assertIn("observation_resumed",notices)
        self.assertEqual(state["active"],["t_one","R"])
        self.assertEqual(calls,["show"])

    def test_confirmed_critical_stop_is_durable_before_signal(self):
        self.add()
        marker = coordinator.prepare_spec_run(self.store,"t_one","R",self.pol,self.cfg)
        self.bind_manager(marker)
        directory = self.streams(marker,[])
        (directory/"exit.json").unlink()
        started = supervisor.read_record(directory,"started")
        with self.store.locked() as state:
            state["runs"]["R"].update(status="running",fingerprint=started)
        self.cfg["output_cap_bytes"] = 1
        (directory/"stdout").write_text("excess")
        stopped = []
        def unit(action,name):
            if self.stop_received(marker) and not stopped:
                self.assertEqual(self.state()["runs"]["R"]["status"],"stopping")
                stopped.append(name)
            return self.manager_info(name, "inactive" if stopped else "active")
        def observe(marker,directory,info,**kw):
            return supervisor.observe(marker,directory,info,proc=lambda _:started,**kw)
        ctl = Controller(self.cfg,unit=unit,observer=observe)
        ctl.tick()
        self.assertEqual(stopped,[marker["unit"]])
        self.assertEqual(self.state()["runs"]["R"]["status"],"stopped_critical")
