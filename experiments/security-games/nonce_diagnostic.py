import json,numpy as np
from run_security_games import load_cipher,pair,integrity
if __name__=="__main__":
    integrity(); p=load_cipher(); a,b=pair("related"); key=bytes(range(32)); n0=bytes(range(16)); n1=bytes(range(1,17))
    def enc(x,n):return p.encrypt_image_secure(x,key,session_nonce=n,max_workers=1)
    x,y,z,w=enc(a,n0),enc(a,n0),enc(a,n1),enc(b,n0)
    def equal(x,y):return bool(np.array_equal(x["encrypted_image"],y["encrypted_image"]) and x["metadata"]==y["metadata"] and x["authentication_tag"]==y["authentication_tag"])
    def q(x):return x["metadata"]["plaintext_context_hex"]
    print(json.dumps(dict(same_key_nonce_plaintext_package_equal=equal(x,y),same_plaintext_fresh_nonce_package_equal=equal(x,z),same_key_nonce_plaintext_context_equal=q(x)==q(y),different_plaintext_same_nonce_context_equal=q(x)==q(w),same_plaintext_fresh_nonce_context_equal=q(x)==q(z)),indent=2))
