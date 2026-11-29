"""QA-only persistent signed status cache. Single writer, trusted local directory."""
import base64,json,os,tempfile,time
from email.utils import parsedate_to_datetime
from pathlib import Path
from sync import unique,verify

MAX_ENVELOPE=12*1024*1024
def decode(data):
    if not isinstance(data,bytes) or not 0<len(data)<=MAX_ENVELOPE:raise ValueError("invalid envelope size")
    return json.loads(data,object_pairs_hook=unique)

def ordering(new,old):
    a,b=new["payload"],old["payload"]
    newer=parsedate_to_datetime(a["date"])
    older=parsedate_to_datetime(b["date"])
    if newer<older or a["fetched_at"]<b["fetched_at"]:raise ValueError("snapshot rollback")
    if newer==older:
        if a["body_sha256"]!=b["body_sha256"]:raise ValueError("same date conflicts")
        return False
    return True

class SnapshotCache:
    def __init__(self,path,pinned,clock=time.time):
        self.path=Path(path);self.pinned=pinned;self.clock=clock
    def _read(self):
        with self.path.open("rb") as f:return decode(f.read(MAX_ENVELOPE+1))
    def refresh(self,fetch):
        data=fetch()
        new=decode(data)
        verify(new,self.pinned,self.clock())
        try:old=self._read()
        except FileNotFoundError:old=None
        if old is not None:
            # Authenticate even expired prior data for the persistent rollback watermark.
            verify(old,self.pinned,old["payload"]["fetched_at"])
            if not ordering(new,old):
                verify(old,self.pinned,self.clock())
                return "unchanged"
        path=None
        try:
            with tempfile.NamedTemporaryFile(dir=self.path.parent,prefix=".snapshot-",delete=False) as f:
                path=f.name;f.write(data);f.flush();os.fsync(f.fileno())
            verify(new,self.pinned,self.clock())
            os.replace(path,self.path);path=None
            return "updated"
        finally:
            if path is not None:os.unlink(path)
    def is_revoked(self,serial):
        if type(serial)!=int or serial<=0:raise ValueError("invalid serial")
        env=self._read()
        verify(env,self.pinned,self.clock())
        entries=json.loads(base64.b64decode(env["payload"]["body_b64"]),object_pairs_hook=unique)["entries"]
        return any(int(s,16)==serial for s in entries)
