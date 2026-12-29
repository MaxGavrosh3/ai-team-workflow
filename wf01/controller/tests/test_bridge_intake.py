import json
from permanent_fixture import Lab, request
from wf01 import bridge, core


class Intake(Lab):
    def test_cursor_knowledge_bytes_and_duplicate(self):
        msg = request(task_id="t_given")
        msg["result_stage"]="code"
        def comment(i,msg): return {"id":i,"body":json.dumps(msg)}
        old = comment(40, msg)
        kw = {"lookup":lambda tid:{"id":tid}, "create":lambda *_:self.fail("duplicate create")}
        bridge.consume_comments(self.store,[old],**kw)
        self.assertFalse(self.state()["tasks"])
        knowledge = dict(protocol="sz-handoff-v1",type="knowledge_draft",message_id="SZ-KNOW",payload="Synthetic note")
        bridge.consume_comments(self.store,[old,comment(41,msg),comment(42,msg),comment(43,knowledge),
                                           {"id":44,"body":json.dumps(msg,indent=2)}],**kw)
        s = self.state()
        self.assertEqual(s["cursors"]["issue413"],dict(last_comment_id=44,installed_epoch_comment_id=40))
        self.assertEqual(list(s["tasks"]),["t_given"])
        self.assertEqual(s["knowledge"]["SZ-KNOW"]["payload"],"Synthetic note")
        acks = [json.loads(e["body"]) for e in s["outbox"].values() if e["kind"]=="issue_ack"]
        self.assertEqual({a["stage"] for a in acks},{"received","duplicate","rejected","knowledge_recorded"})
        self.assertEqual(next(a for a in acks if a["stage"]=="received")["kanban_task_id"],"t_given")

    def test_create_uncertain_then_tag(self):
        msg = request()
        calls = []
        def create(tag,stage):
            calls.append((tag,stage))
            raise OSError("uncertain")
        kw = dict(lookup=lambda tid:{"id":tid},create=create,comments=[{"body":json.dumps(msg)}])
        bridge.poll_issue(self.store.directory,**kw)
        bridge.poll_issue(self.store.directory,search=lambda tag:["t_real","t_other"],**kw)
        bridge.poll_issue(self.store.directory, search=lambda tag: [], **kw)
        self.assertFalse(self.state()["tasks"])
        acks = [json.loads(e["body"]) for e in self.state()["outbox"].values() if e["kind"] == "issue_ack"]
        self.assertEqual({a["stage"] for a in acks}, {"registration_pending"})
        self.assertTrue(all(a["kanban_task_id"] is None for a in acks))
        bridge.poll_issue(self.store.directory,search=lambda tag:["t_real"],**kw)
        self.assertEqual(self.state()["work_keys"][msg["work_key"]],"t_real")
        self.assertEqual(calls,[("sz-wf01:"+msg["work_key"],"triage")])
