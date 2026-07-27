# Signed Identity Binding

An initiator signs a fresh nonce together with the identities of both peers.
The responder accepts only a message whose outer identities and signed
identities agree.  Every acceptance must therefore correspond to an initiator
run for the same peer pair and nonce.
