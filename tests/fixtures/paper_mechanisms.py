"""Unreviewed development sources, never protocol proofs or blind samples."""
import json
from pathlib import Path

from sylph_tr.rag.paper_collection import build_collection, digest, json_bytes

CHALLENGE = '''theory Challenge
begin
builtins: signing

rule Register:
  [ Fr(~sk) ] --[ Registered($A,pk(~sk)) ]-> [ !Pub($A,pk(~sk)), !Priv($A,~sk) ]

rule Issue:
  [ Fr(~n) ] --[ Issued($B,~n) ]-> [ Pending($B,~n), Out(~n) ]

rule Respond:
  [ !Priv($A,sk), In(n) ] --[ Running($A,$B,n) ]-> [ Out(<$A,sign(n,sk)>) ]

// Unreviewed illustration: registration trust and session correspondence need checking.
rule Accept:
  [ Pending($B,n), !Pub($A,pkA), In(<$A,sig>) ]
  --[ Eq(verify(sig,n,pkA),true), Commit($B,$A,n) ]-> [ Done($B,$A,n) ]

restriction Equality:
  "All x y #i. Eq(x,y) @ i ==> x = y"

lemma authentication:
  "All A B n #i. Commit(B,A,n) @ i ==> (Ex #j. Running(A,B,n) @ j & #j < #i)"

rule Unrelated:
  [ In(x) ] --> [ Out(x) ]
end
'''


def licensed(root: Path, texts=None):
    """Create byte-pinned sources using the existing licensed collection contract."""
    texts = texts or {"challenge.spthy": CHALLENGE}
    raw = root / "raw"
    raw.mkdir(parents=True)
    license_bytes = b"MIT fixture license evidence; development data only\n"
    (raw / "LICENSE").write_bytes(license_bytes)
    files = []
    for name, text in texts.items():
        data = text.encode("utf-8")
        (raw / name).write_bytes(data)
        files.append({"path": name, "local_path": "raw/" + name,
            "sha256": digest(data), "bytes": len(data), "url": "https://example.test/" + name})
    manifest = {"papers": [{"paper_id": "mechanism-dev", "title": "Unreviewed mechanism development fixture"}],
        "sources": [{"source_id": "mechanism-dev", "paper_ids": ["mechanism-dev"],
            "repository": "https://example.test/mechanism-dev", "revision": "a" * 40,
            "license_id": "MIT", "status": "licensed_reference", "version_relation": "development fixture",
            "license_evidence": [{"local_path": "raw/LICENSE", "sha256": digest(license_bytes),
                "bytes": len(license_bytes)}], "files": files}]}
    path = root / "sources.json"
    path.write_bytes(json_bytes(manifest))
    build_collection(root, path, root / "collection")
    config = root / "file.json"
    config.write_bytes(json_bytes({"schema_version": "sylph-tr.paper-reference-runtime/1",
        "authority": "explanation_only", "index": "collection",
        "index_manifest_sha256": digest((root / "collection/manifest.json").read_bytes())}))
    return config
