#!/usr/bin/env python3
"""Generate synthetic fixture source and public verification key in an owned directory."""
import base64,json,os,pathlib,subprocess,sys
root=pathlib.Path(sys.argv[1]).resolve(strict=True)
assert root.is_dir() and root.stat().st_uid==os.getuid() and not root.stat().st_mode&0o077
key=root/'synthetic.pem'
subprocess.run(['openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:prime256v1','-out',key],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
key.chmod(0o600)
der=subprocess.run(['openssl','pkcs8','-topk8','-nocrypt','-in',key,'-outform','DER'],check=True,capture_output=True).stdout
subprocess.run(['openssl','pkey','-in',key,'-pubout','-out',root/'bitwarden-fixture-public.pem'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
item={'object':'item','id':'00112233-4455-6677-8899-aabbccddeeff','type':1,'name':'imported','notes':'synthetic private note','favorite':False,'reprompt':1,
 'login':{'username':'imported-user','password':'imported-secret','uris':[{'uri':'https://login.example.test/signin','match':3}],
 'fido2Credentials':[{'credentialId':'b64.AQIDBA','keyType':'public-key','keyAlgorithm':'ECDSA','keyCurve':'P-256','keyValue':base64.urlsafe_b64encode(der).rstrip(b'=').decode(),'rpId':'example.test','userHandle':'BQYH','counter':'0','discoverable':'true'}]}}
(root/'bitwarden-fixture-items.json').write_text(json.dumps([item],separators=(',',':')))
(root/'bitwarden-fixture-items.json').chmod(0o600)
key.unlink() # only the synthetic imported representation remains for fixture input
