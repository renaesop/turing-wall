package gateway

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var secret = make([]byte, 32)

func init() {
	if _, err := rand.Read(secret); err != nil {
		panic(err)
	}
}

func sign(ts, binding string) string {
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "%s|%s", ts, binding)
	return hex.EncodeToString(mac.Sum(nil))
}

func verified(token, binding string, now int64) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 100 {
		return false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || now < ts || now >= ts+300 || !hmac.Equal([]byte(parts[1]), []byte(sign(parts[0], binding))) {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	return sum[0] == 0 && sum[1] < 16
}

// Strip this gateway-only cookie before proxying, including when a rule has expired.
func takeProof(r *http.Request) string {
	if !strings.Contains(r.Header.Get("Cookie"), "tw_proof=") {
		return ""
	}
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	token := ""
	for _, c := range cookies {
		if c.Name == "tw_proof" {
			token = c.Value
		} else {
			r.AddCookie(c)
		}
	}
	return token
}

func challenge(w http.ResponseWriter, r *http.Request, binding string) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := sign(ts, binding)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; frame-ancestors 'none'")
	w.Header().Set("Retry-After", "5")
	w.WriteHeader(http.StatusTooManyRequests)
	fmt.Fprintf(w, `<!doctype html><meta charset=utf-8><title>Browser check</title>
 <p id="msg">Checking your browser. JavaScript and a secure connection are required.</p>
 <script nonce="%s">
 (async()=>{
 const seed="%s.%s.", encode=new TextEncoder();
 for(let n=0;n<100000;n++){
   let proof=seed+n;
   let bytes=new Uint8Array(await crypto.subtle.digest("SHA-256",encode.encode(proof)));
   if(bytes[0]===0 && bytes[1]<16){
     document.cookie="tw_proof="+proof+"; Max-Age=300; SameSite=Strict; Path=/"+(location.protocol==="https:"?"; Secure":"");
     if(%t && document.cookie.includes("tw_proof=")){location.reload()}
     else{document.getElementById("msg").textContent="Check complete. Please retry your request."}
     break;
   }
 }
 })()
 </script>`, nonce, ts, nonce, r.Method == http.MethodGet)
}
