# Office private sessions and carousel placement

The private Office API is account scoped and requires the configured
`KUROSHIO_OFFICE_OWNER_DID`. `POST /api/auth/office/private-sessions` accepts
`{"agent":"levi","message":"..."}`. Valid representatives are Levi,
Sebastian, Scuttle, Ursula, and Triton. The response records a `requested`
session. `GET` on the same path lists the owner's sessions; `GET` and `POST`
`/api/auth/office/private-sessions/{id}/messages` read and append owner messages.
No worker reply or presence is synthesized. A real agent transport must accept
the request and write authenticated responses before the UI calls it live chat.

Levi is the Office coordinator. Sebastian, Scuttle, Ursula, and Triton each
manage their own carousel. An agent may be a temporary guest on another
carousel only when its home is unavailable. Guest hosting never changes its
home identity or the host manager's identity, and must expire. The
`CarouselGuestPlacement` protocol type checks these rules; a signed lease,
availability evidence, and worker enforcement are still required before
automatic failover can be enabled.

Node inventory discussed for routing: two Raspberry Pi nodes and the
workstation are current physical nodes; Olympus is a logical/root node whose
separate host and failover remain unverified. The seed node and Lemuria client
nodes are in progress. Routing should use registered node claims and observed
health, rather than assigning any of these labels a fabricated online state.

The current Office browser page is a legacy HTML/JavaScript client. The
Rust-only platform mandate prevents adding another JavaScript chat flow there.
Wire this API into the Rust/WASM Office client and connect it to the authenticated
agent harness before presenting it as a working one-on-one conversation.
