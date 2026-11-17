# SANER 2026 protocol-modeling reproduction audit

## Result

The public AutoSM baseline is installed and its local application is runnable. The new knowledge-injection method from *How Well Does Knowledge Injection Enhance LLM-Aided Formal Protocol Modeling?* cannot currently be reproduced exactly from public artifacts.

## Installed layout

- `envs/autosm`: Python 3.10.20 virtual environment.
- `repos/AutoSM`: official AutoSM repository at commit `c0fd24320cbadea32e97012436395921a67f0516`.
- `tools/uv`: portable `uv` used to install Python and dependencies entirely under drive D.
- `requirements-lock.txt`: resolved package versions, including the required `Werkzeug==2.2.3` compatibility pin.
- `run_autosm.ps1`: starts the local AutoSM web UI.
- `verify_setup.ps1`: repeats the local import, route, benchmark, and dependency checks.

## Verified locally

- Python package compatibility: passed.
- AutoSM source compilation/import: passed.
- Flask home page: HTTP 200 through Flask's test client.
- Benchmark-loading route: HTTP 200.
- Benchmark database: 18 cases.
- Reference models: 36 `.spthy` files, all with valid `theory ... end` envelopes.

Run the checks:

```powershell
powershell -ExecutionPolicy Bypass -File D:\rag-tr-reproduction\verify_setup.ps1
```

Start the UI:

```powershell
powershell -ExecutionPolicy Bypass -File D:\rag-tr-reproduction\run_autosm.ps1
```

Then open `http://127.0.0.1:5000`.

## Exact-reproduction gaps

The paper does not publish the proposed pipeline's source code or an artifact link. It also omits the following materials needed to reproduce its reported 20-protocol experiment:

- the knowledge graph contents and its 9-node/12-relation schema implementation;
- the train/retrieval corpus and the exact train-test split;
- the sentence-embedding model and the values of similarity weights alpha and beta;
- the IR extraction, modeling, syntax-repair, and verification-refinement prompts;
- the exact natural-language descriptions for all 20 evaluation protocols;
- the generated models, random seeds, raw five-run outputs, and per-protocol lemma results;
- the Tamarin version and full command line.

The paper also reports incompatible improvement values: Table I states AutoSM `10/20` versus the proposed method `18/20`, which is a 40-percentage-point increase (or an 80% relative increase), while the abstract and conclusion state `23.68%`.

## Remaining runtime requirements

End-to-end AutoSM generation requires an LLM API credential and incurs API usage. No credential is stored by this setup. Tamarin is not available natively on this Windows machine; the official installation guide recommends WSL2 with Ubuntu. WSL2 is enabled, but no Linux distribution is installed. Installing a distribution is a system-level change and was not performed automatically.

## Public references checked

- Paper program page: https://conf.researchr.org/details/saner-2026/saner-2026-early-research-achievement-era--track/6/How-Well-Does-Knowledge-Injection-Enhance-LLM-aided-Formal-Protocol-Modeling-
- AutoSM artifact: https://github.com/zerrymore/AutoSM
- Tamarin installation: https://tamarin-prover.com/install.html
- Related, non-official TamarinAgent implementation: https://github.com/laplace1002/TamarinAgent
- CryptoFormalEval artifact: https://github.com/Cristian-Curaba/CryptoFormalEval
