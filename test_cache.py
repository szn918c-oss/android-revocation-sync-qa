import copy,json,tempfile,unittest
from pathlib import Path
from email.utils import formatdate
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sync import build,canonical
from snapshot_cache import SnapshotCache

class CacheTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"snapshot.json"
        self.key=Ed25519PrivateKey.generate()
        self.now=1700000000
        self.cache=SnapshotCache(self.path,self.key.public_key().public_bytes_raw(),lambda:self.now)
        self.first=self.snapshot(self.now-10,"ab")
    def snapshot(self,date,serial):
        body=canonical({"entries":{serial:{"status":"REVOKED"}}})
        return canonical(build(body,{"Date":formatdate(date,usegmt=True),"Age":"0","Cache-Control":"public, max-age=60"},self.now,0,self.key))
    def install(self,data):return self.cache.refresh(lambda:data)
    def offline(self):raise OSError("simulated offline")
    def test_update_restart(self):
        self.install(self.first)
        self.assertTrue(self.cache.is_revoked(0xab))
        self.now+=15
        self.install(self.snapshot(self.now,"cd"))
        c=SnapshotCache(self.path,self.key.public_key().public_bytes_raw(),lambda:self.now)
        self.assertTrue(c.is_revoked(0xcd))
        self.assertFalse(c.is_revoked(0xab))
    def test_network_failure_preserves_cache(self):
        self.install(self.first)
        with self.assertRaises(OSError):self.cache.refresh(self.offline)
        self.assertEqual(self.path.read_bytes(),self.first)
        self.assertTrue(self.cache.is_revoked(0xab))
    def test_expired_fails_closed_then_recovers(self):
        self.install(self.first);self.now+=51
        with self.assertRaises(ValueError):self.cache.is_revoked(0xab)
        with self.assertRaises(OSError):self.cache.refresh(self.offline)
        self.install(self.snapshot(self.now,"cd"))
        self.assertTrue(self.cache.is_revoked(0xcd))
    def test_rollback_rejected_after_restart(self):
        self.install(self.first)
        self.now+=5; older=self.snapshot(self.now-20,"cd")
        c=SnapshotCache(self.path,self.key.public_key().public_bytes_raw(),lambda:self.now)
        with self.assertRaises(ValueError):c.refresh(lambda:older)
        self.assertEqual(self.path.read_bytes(),self.first)
    def test_same_date_different_body_rejected(self):
        self.install(self.first)
        with self.assertRaises(ValueError):self.install(self.snapshot(self.now-10,"cd"))
        self.assertEqual(self.path.read_bytes(),self.first)
    def test_same_date_does_not_extend(self):
        self.install(self.first); self.now+=1
        self.install(self.snapshot(self.now-11,"ab"))
        self.assertEqual(self.path.read_bytes(),self.first)
    def test_tamper_preserves_cache(self):
        self.install(self.first)
        doc=json.loads(self.first);doc["payload"]["expires_at"]+=5
        with self.assertRaises(Exception):self.install(canonical(doc))
        self.assertEqual(self.path.read_bytes(),self.first)
    def test_cold_outage(self):
        with self.assertRaises(OSError):self.cache.refresh(self.offline)
        with self.assertRaises(FileNotFoundError):self.cache.is_revoked(0xab)
    def test_failed_replace_preserves_old(self):
        from unittest.mock import patch
        self.install(self.first);self.now+=5
        with patch("snapshot_cache.os.replace",side_effect=OSError("disk unavailable")):
            with self.assertRaises(OSError):self.install(self.snapshot(self.now,"cd"))
        self.assertEqual(self.path.read_bytes(),self.first)
        self.assertEqual(list(self.path.parent.iterdir()),[self.path])
if __name__=="__main__":unittest.main(verbosity=2)
