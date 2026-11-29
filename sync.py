"""Public Android attestation status snapshot. No device or customer data."""
import base64
import hashlib
import json
import math
import os
import re
import sys
import time
import urllib.request
from email.utils import parsedate_to_datetime
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey

URL="https://android.googleapis.com/attestation/status"
LIMIT=8*1024*1024
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def unique(pairs):
    d={}
    for k,v in pairs:
        if k in d:raise ValueError("duplicate JSON key")
        d[k]=v
    return d
def validate_body(body):
    if not 0<len(body)<=LIMIT:raise ValueError("invalid body size")
    entries=json.loads(body,object_pairs_hook=unique)["entries"]
    if not isinstance(entries,dict) or not entries:raise ValueError("empty or invalid entries")
    for s,v in entries.items():
        if not re.fullmatch("[0-9a-f]+",s) or not isinstance(v,dict) or v.get("status") not in ("REVOKED","SUSPENDED"):
            raise ValueError("invalid entry")
    return len(entries)
def expiry(headers,received,elapsed):
    directives=[x.strip().lower() for x in headers["Cache-Control"].split(",")]
    if any(x.split("=")[0] in ("no-cache","no-store") for x in directives):raise ValueError("uncacheable")
    ages=[x[8:] for x in directives if x.startswith("max-age=")]
    age=headers.get("Age","0")
    if len(ages)!=1 or not re.fullmatch("[0-9]{1,10}",ages[0]) or not re.fullmatch("[0-9]{1,10}",age):raise ValueError("invalid freshness")
    date=parsedate_to_datetime(headers["Date"])
    if date.tzinfo is None:raise ValueError("invalid date")
    apparent=received-date.timestamp()
    if apparent < -60:raise ValueError("future response")
    end=math.floor(received+min(86400,int(ages[0]))-max(0,math.ceil(apparent),int(age))-math.ceil(elapsed))
    if end<=received:raise ValueError("stale response")
    return end
def build(body,headers,received,elapsed,key):
    count=validate_body(body)
    doc={"schema":1,"source":URL,"fetched_at":math.floor(received),"expires_at":expiry(headers,received,elapsed),
         "date":headers["Date"],"age":headers.get("Age","0"),"cache_control":headers["Cache-Control"],
         "body_sha256":hashlib.sha256(body).hexdigest(),"body_b64":base64.b64encode(body).decode("ascii")}
    return {"payload":doc,"signature":base64.b64encode(key.sign(canonical(doc))).decode("ascii")}
def verify(envelope,pinned,now=None):
    now=time.time() if now is None else now
    doc=envelope["payload"]
    Ed25519PublicKey.from_public_bytes(pinned).verify(base64.b64decode(envelope["signature"],validate=True),canonical(doc))
    if doc["schema"]!=1 or doc["source"]!=URL:raise ValueError("wrong source or schema")
    fetched,end=doc["fetched_at"],doc["expires_at"]
    if type(fetched)!=int or type(end)!=int or fetched>now+60 or not fetched<end or end<=now:raise ValueError("stale or future snapshot")
    upper=expiry({"Date":doc["date"],"Age":doc["age"],"Cache-Control":doc["cache_control"]},fetched,0)
    if end>upper:raise ValueError("extended lifetime")
    body=base64.b64decode(doc["body_b64"],validate=True)
    if hashlib.sha256(body).hexdigest()!=doc["body_sha256"]:raise ValueError("digest mismatch")
    return validate_body(body),end
def fetch():
    req=urllib.request.Request(URL,headers={"Accept":"application/json","Cache-Control":"no-cache"})
    start=time.monotonic()
    with urllib.request.urlopen(req,timeout=25) as r:
        if r.status!=200 or r.geturl()!=URL or r.headers.get_content_type()!="application/json":raise ValueError("unexpected response")
        body=r.read(LIMIT+1); headers={k:r.headers.get(k, '') for k in ('Date','Cache-Control')}; headers['Age']=r.headers.get('Age','0')
    return body,headers,time.time(),time.monotonic()-start
if __name__=="__main__":
    if sys.argv[1]=="fetch":
        private=Ed25519PrivateKey.from_private_bytes(base64.b64decode(os.environ["SNAPSHOT_SIGNING_KEY"],validate=True))
        env=build(*fetch(),private)
        count,end=verify(env,private.public_key().public_bytes_raw())
        Path(sys.argv[2]).write_bytes(canonical(env))
        print("validated entries",count,"expires UTC epoch",end)
    elif sys.argv[1]=="verify":
        path=Path(sys.argv[2])
        if path.stat().st_size>12*1024*1024:raise ValueError("envelope too large")
        env=json.loads(path.read_bytes(),object_pairs_hook=unique)
        count,end=verify(env,bytes.fromhex(sys.argv[3]))
        print("validated entries",count,"remaining seconds",int(end-time.time()))
    else:raise ValueError("unknown command")
