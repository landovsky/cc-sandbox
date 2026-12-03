// e2e/revokesign signs one revoke{owner,machine,sid,gen} with a dev key file and prints it, for e2e/08-policy-call.
//
// Why it exists: in direct mode the MCP endpoint runs in a container whose owner listener (POST /_ccsbx/revoke) is on
// that container's loopback, where hostd cannot post. The test signs the revoke the way the signer does for hostd
// (token.SignRevoke, the machine key) and posts it from inside the container, so the endpoint's real RevokeHandler and
// its cut of open requests are what get checked. Test-only: it reads the e2e realm's dev key, never a real one.
//
// Usage: revokesign --key-file F --owner tomas --machine hp-ubuntu --sid S --gen N
// Output: line 1 the X-Ccsbx-Revoke header value, line 2 the JSON body.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/landovsky/cc-sandbox/internal/token"
)

func main() {
	keyFile := flag.String("key-file", "", "the dev signing key (base64 seed, 0600)")
	owner := flag.String("owner", "tomas", "owner named in the revoke")
	machine := flag.String("machine", "hp-ubuntu", "machine named in the revoke")
	sid := flag.String("sid", "", "session id")
	gen := flag.Int("gen", 1, "generation: this one and every earlier one are revoked")
	flag.Parse()
	if *keyFile == "" || *sid == "" {
		fmt.Fprintln(os.Stderr, "revokesign: --key-file and --sid are required")
		os.Exit(2)
	}
	k, err := token.LoadKeyFile(*keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "revokesign:", err)
		os.Exit(1)
	}
	body, _ := json.Marshal(token.RevokeBody{Owner: *owner, Machine: *machine, Sid: *sid, Gen: *gen})
	fmt.Println(token.SignRevoke(k, body, time.Now()))
	fmt.Println(string(body))
}
