# Password Challenge-Response

A client and server share a fresh password.  The server emits a fresh
challenge, and the client responds with a hash of the password and challenge.
The password must remain secret, and every server acceptance must correspond to
a client response for the same identity and challenge.
