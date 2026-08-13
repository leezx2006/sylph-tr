# Signed Diffie-Hellman Binding

The responder signs both peer identities and both Diffie-Hellman shares.  The
initiator accepts the response only when all four values match its local state.
An accepted session key must match a responder session for the same peers.
