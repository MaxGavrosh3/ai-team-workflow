import json
from permanent_fixture import Lab
from wf01 import core


class Migration(Lab):
    def test_backup_exact_bytes_and_idempotence(self):
        path = self.store.directory/"state.json"
        old = {"tasks":{"old":{"history":[{"model":"gpt-6-sol","reasoning":"medium"}]}},"receipts":{"once":"used"}}
        data = json.dumps(old,indent=2).encode()
        path.write_bytes(data)
        self.assertEqual(core.migrate_state(self.store,dry_run=True),{"from":1,"to":2})
        self.assertEqual(path.read_bytes(),data)
        core.migrate_state(self.store)
        backup = self.store.directory/"backups"/("state.v1."+core.digest(data)+".json")
        self.assertEqual(backup.read_bytes(),data)
        self.assertEqual(backup.stat().st_mode & 0o777,0o600)
        core.migrate_state(self.store)
        new = self.state()
        self.assertEqual(new["tasks"],old["tasks"])
        self.assertEqual(new["receipts"],old["receipts"])
        self.assertEqual(len(new["migrations"]),1)
        path.write_text('{"state_version":99}')
        with self.assertRaises(core.Blocked):
            core.migrate_state(self.store)
        self.assertEqual(path.read_text(),'{"state_version":99}')
