# Public current-schema candidate request

`request.json` is a newly authored development proposal for the public
SignedChallenge source in `benchmarks/public-trace-pilot-v3/source.txt`.
The original frozen pilot files are unchanged. This request uses
`requirement-semantic-plan/3.0` and explicitly declares goal participants,
the challenge session, Bob's acceptance policy, the absence of shared keys,
value sources and the three source-authored atomic groups. These choices are
recorded in the copied source text;
they are not an automatic migration procedure for arbitrary old V7 inputs.

The request is not user confirmation or fidelity evidence. Candidate preparation
and checks retain `user_confirmed=false` and `accepted=false`. Historical V7
training used an older input schema, so this current-schema entry needs fresh
model evaluation before any claim about its neural generation quality.

```sh
python tools/training/manage_v7_release.py prepare --request examples/lora-v7/request.json --output .local/v7/prepare-01
```
