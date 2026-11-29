import copy,time,unittest
from email.utils import formatdate
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sync import build,verify,canonical
import base64
class TestSync(unittest.TestCase):
    def setUp(self):
        self.now=int(time.time())
        self.key=Ed25519PrivateKey.generate()
        self.pub=self.key.public_key().public_bytes_raw()
        self.body=b'{"entries":{"ab":{"status":"REVOKED"}}}'
        self.headers={"Date":formatdate(self.now-30,usegmt=True),"Age":"30","Cache-Control":"public, max-age=60"}
        self.env=build(self.body,self.headers,self.now,1,self.key)
    def test_valid(self):
        self.assertEqual(verify(self.env,self.pub,self.now),(1,self.now+29))
    def test_expiry(self):
        with self.assertRaises(ValueError):verify(self.env,self.pub,self.now+30)
    def test_tamper(self):
        env=copy.deepcopy(self.env);env["payload"]["expires_at"]+=1
        with self.assertRaises(Exception):verify(env,self.pub,self.now)
    def test_wrong_key(self):
        with self.assertRaises(Exception):verify(self.env,Ed25519PrivateKey.generate().public_key().public_bytes_raw(),self.now)
    def test_reject_signed_extended_expiry(self):
        env=copy.deepcopy(self.env);env["payload"]["expires_at"]=self.now+100
        env["signature"]=base64.b64encode(self.key.sign(canonical(env["payload"]))).decode()
        with self.assertRaises(ValueError):verify(env,self.pub,self.now)
    def test_old_date(self):
        self.headers["Date"]=formatdate(self.now-70,usegmt=True);self.headers["Age"]="0"
        with self.assertRaises(ValueError):build(self.body,self.headers,self.now,0,self.key)
    def test_bad_body(self):
        for b in (b'{}',b'{"entries":{}}',b'{"entries":{"ab":{"status":"UNKNOWN"}}}'):
            with self.assertRaises((ValueError,KeyError)):build(b,self.headers,self.now,0,self.key)
if __name__=="__main__":unittest.main(verbosity=2)
